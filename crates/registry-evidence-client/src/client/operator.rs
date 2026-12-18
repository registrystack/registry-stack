//! The credential status operator routes: the pending reinstatements, and
//! suspend, revoke and reinstate of one entry.
//!
//! These calls are for operator tooling, not for a relying party. The
//! deployment answers only a caller its operator admission admits, and
//! records the caller's verified subject as the operator. A change names one
//! entry as `<list-id>/<index>`, never a selector value, and carries the
//! caller's idempotency key: a repeat under the same key and body answers
//! the first answer, so a caller that lost an answer repeats the call with
//! the same key. The client never generates a key and never resends.
//! Every input is checked before a token is acquired or a byte is sent.

use std::collections::BTreeMap;

use reqwest::{
    header::{ACCEPT, CONTENT_TYPE},
    Method, StatusCode,
};
use serde::{Deserialize, Serialize};

use super::{Credential, EvidenceClient, JSON_MEDIA_TYPE};
use crate::{error::EvidenceClientError, wire::decode_response_object};

const PENDING_PATH: &str = "v1/operator/credential-status/pending";
const SUSPENSIONS_PATH: &str = "v1/operator/credential-status/suspensions";
const REVOCATIONS_PATH: &str = "v1/operator/credential-status/revocations";
const REINSTATEMENTS_PATH: &str = "v1/operator/credential-status/reinstatements";
const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";

/// The longest idempotency key the deployment accepts.
pub const MAXIMUM_IDEMPOTENCY_KEY_BYTES: usize = 128;
/// The most items a pending page may hold.
pub const MAXIMUM_PENDING_PAGE_SIZE: u32 = 100;
const MAXIMUM_CASE_REFERENCE_BYTES: usize = 256;
const MAXIMUM_CURSOR_BYTES: usize = 256;

/// One change to one status entry.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusEntryChange {
    entry: String,
    case_reference: String,
    reason: String,
}

impl StatusEntryChange {
    /// A change of `entry` (`<list-id>/<index>`: the list identifier at the
    /// end of the credential's status list URI, and its `idx`) for the case
    /// `case_reference` (1 to 256 bytes, no control characters) under the
    /// closed reason category `reason` (a lower-case letter, then up to 63
    /// lower-case letters, digits or hyphens). No refusal repeats a value.
    pub fn new(
        entry: impl Into<String>,
        case_reference: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<Self, EvidenceClientError> {
        let (entry, case_reference, reason) = (entry.into(), case_reference.into(), reason.into());
        if !is_entry(&entry) {
            return Err(EvidenceClientError::configuration(
                "a status entry is <list-id>/<index>: 22 base64url characters and a decimal index",
            ));
        }
        if !(1..=MAXIMUM_CASE_REFERENCE_BYTES).contains(&case_reference.len())
            || case_reference.chars().any(char::is_control)
        {
            return Err(EvidenceClientError::configuration(
                "a case reference must be 1 to 256 bytes with no control characters",
            ));
        }
        if !is_reason(&reason) {
            return Err(EvidenceClientError::configuration(
                "a reason category is a lower-case letter, then up to 63 lower-case letters, digits or hyphens",
            ));
        }
        Ok(Self {
            entry,
            case_reference,
            reason,
        })
    }

    #[must_use]
    pub fn entry(&self) -> &str {
        &self.entry
    }
}

impl std::fmt::Debug for StatusEntryChange {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StatusEntryChange")
            .field("entry", &self.entry)
            .field("case_reference", &"[REDACTED]")
            .field("reason", &self.reason)
            .finish()
    }
}

/// What a change did: the entries it named, and how many changed, already
/// held the status, or were refused. A refused entry is answered as an
/// error, so a returned report names none.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusChangeReport {
    pub action: String,
    pub matched: u64,
    pub changed: u64,
    pub unchanged: u64,
    pub refused: BTreeMap<String, u64>,
}

/// One suspended entry whose source now says valid. Reinstating it approves
/// it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingReinstatement {
    pub entry: String,
    pub requirement: String,
    pub source_revision: i64,
    pub observed_at: String,
}

/// One page of pending reinstatements.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingReinstatementPage {
    pub items: Vec<PendingReinstatement>,
    /// The cursor of the next page; absent on the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

impl EvidenceClient {
    /// Read one page of pending reinstatements: after `cursor` (a previous
    /// page's `next_cursor`), at most `limit` items (1 to 100; the
    /// deployment's default when absent). Sent once.
    pub async fn pending_reinstatements(
        &self,
        cursor: Option<&str>,
        limit: Option<u32>,
    ) -> Result<PendingReinstatementPage, EvidenceClientError> {
        if cursor.is_some_and(|cursor| cursor.is_empty() || cursor.len() > MAXIMUM_CURSOR_BYTES) {
            return Err(EvidenceClientError::configuration(
                "a pending cursor is the nextCursor of a previous page",
            ));
        }
        if limit.is_some_and(|limit| !(1..=MAXIMUM_PENDING_PAGE_SIZE).contains(&limit)) {
            return Err(EvidenceClientError::configuration(
                "a pending page limit is 1 to 100",
            ));
        }
        let mut url = self.endpoint(PENDING_PATH)?;
        {
            let mut query = url.query_pairs_mut();
            if let Some(cursor) = cursor {
                query.append_pair("cursor", cursor);
            }
            if let Some(limit) = limit {
                query.append_pair("limit", &limit.to_string());
            }
        }
        if url.query() == Some("") {
            url.set_query(None);
        }
        let request = self
            .http
            .request(Method::GET, url)
            .header(ACCEPT, JSON_MEDIA_TYPE);
        self.operator_answer(request).await
    }

    /// Suspend one entry under the caller's `idempotency_key`. Sent once.
    pub async fn suspend_status_entry(
        &self,
        idempotency_key: &str,
        change: &StatusEntryChange,
    ) -> Result<StatusChangeReport, EvidenceClientError> {
        self.change_status_entry(SUSPENSIONS_PATH, idempotency_key, change)
            .await
    }

    /// Revoke one entry under the caller's `idempotency_key`. Revocation is
    /// final. Sent once.
    pub async fn revoke_status_entry(
        &self,
        idempotency_key: &str,
        change: &StatusEntryChange,
    ) -> Result<StatusChangeReport, EvidenceClientError> {
        self.change_status_entry(REVOCATIONS_PATH, idempotency_key, change)
            .await
    }

    /// Move one suspended entry back to valid under the caller's
    /// `idempotency_key`; this also approves a pending reinstatement. Sent
    /// once.
    pub async fn reinstate_status_entry(
        &self,
        idempotency_key: &str,
        change: &StatusEntryChange,
    ) -> Result<StatusChangeReport, EvidenceClientError> {
        self.change_status_entry(REINSTATEMENTS_PATH, idempotency_key, change)
            .await
    }

    async fn change_status_entry(
        &self,
        path: &str,
        idempotency_key: &str,
        change: &StatusEntryChange,
    ) -> Result<StatusChangeReport, EvidenceClientError> {
        if !is_idempotency_key(idempotency_key) {
            return Err(EvidenceClientError::configuration(
                "an idempotency key is 1 to 128 visible ASCII characters",
            ));
        }
        let body = serde_json::to_vec(change)
            .map_err(|_| EvidenceClientError::configuration("the change could not be encoded"))?;
        let request = self
            .http
            .request(Method::POST, self.endpoint(path)?)
            .header(ACCEPT, JSON_MEDIA_TYPE)
            .header(CONTENT_TYPE, JSON_MEDIA_TYPE)
            .header(IDEMPOTENCY_KEY_HEADER, idempotency_key)
            .body(body);
        self.operator_answer(request).await
    }

    /// Send one operator request with the caller's credential and decode a
    /// JSON answer under the metadata bound.
    async fn operator_answer<T: serde::de::DeserializeOwned>(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<T, EvidenceClientError> {
        let response = self.exchange(request, Credential::Required).await?;
        let body = self
            .expect_success(response, JSON_MEDIA_TYPE, self.config.max_metadata_bytes)
            .await?;
        decode_response_object(&body.body).map_err(|()| EvidenceClientError::Protocol {
            status: StatusCode::OK.as_u16(),
            code: None,
            trace_id: body.trace_id,
            retry_after_seconds: None,
        })
    }
}

fn is_idempotency_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAXIMUM_IDEMPOTENCY_KEY_BYTES
        && key.bytes().all(|byte| byte.is_ascii_graphic())
}

fn is_entry(entry: &str) -> bool {
    let Some((list_id, idx)) = entry.split_once('/') else {
        return false;
    };
    list_id.len() == 22
        && list_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        && !idx.is_empty()
        && idx.bytes().all(|byte| byte.is_ascii_digit())
        && (idx == "0" || !idx.starts_with('0'))
        && idx.parse::<i32>().is_ok()
}

fn is_reason(reason: &str) -> bool {
    let mut bytes = reason.bytes();
    bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && reason.len() <= 64
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use url::Url;
    use wiremock::{
        matchers::{body_json, header, method, path, query_param},
        Mock, MockServer, Request, ResponseTemplate,
    };

    use super::*;
    use crate::{
        config::EvidenceClientConfig, fixtures::signed_evidence, problem::PROBLEM_MEDIA_TYPE,
        token::StaticToken,
    };

    const TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
    const ENTRY: &str = "AAAAAAAAAAAAAAAAAAAAAA/7";

    fn client(server: &MockServer) -> EvidenceClient {
        EvidenceClient::new(EvidenceClientConfig::new_without_peer_policy(
            Url::parse(&server.uri()).unwrap(),
            Arc::new(StaticToken::new("operator-token").unwrap()),
            signed_evidence().trusted_jwks,
            Vec::new(),
        ))
        .unwrap()
    }

    fn json_answer(body: serde_json::Value) -> ResponseTemplate {
        ResponseTemplate::new(200)
            .insert_header("traceparent", TRACEPARENT)
            .set_body_raw(serde_json::to_vec(&body).unwrap(), JSON_MEDIA_TYPE)
    }

    fn problem(status: u16, code: &str, title: &str, detail: &str) -> ResponseTemplate {
        let body = serde_json::json!({
            "type": format!(
                "https://id.registrystack.org/problems/registry-evidence/{}",
                code.replace('.', "/")
            ),
            "title": title,
            "status": status,
            "detail": detail,
            "code": code,
            "traceId": TRACE_ID
        });
        ResponseTemplate::new(status)
            .insert_header("traceparent", TRACEPARENT)
            .set_body_raw(serde_json::to_vec(&body).unwrap(), PROBLEM_MEDIA_TYPE)
    }

    fn change() -> StatusEntryChange {
        StatusEntryChange::new(ENTRY, "CASE-1", "lost-device").unwrap()
    }

    #[tokio::test]
    async fn each_change_posts_its_body_and_the_callers_key_to_its_route() {
        let server = MockServer::start().await;
        for (route, action) in [
            ("/v1/operator/credential-status/suspensions", "suspend"),
            ("/v1/operator/credential-status/revocations", "revoke"),
            ("/v1/operator/credential-status/reinstatements", "reinstate"),
        ] {
            Mock::given(method("POST"))
                .and(path(route))
                .and(header("authorization", "Bearer operator-token"))
                .and(header("idempotency-key", "key-1"))
                .and(header("content-type", JSON_MEDIA_TYPE))
                .and(body_json(serde_json::json!({
                    "entry": ENTRY, "caseReference": "CASE-1", "reason": "lost-device"
                })))
                .respond_with(json_answer(serde_json::json!({
                    "action": action, "matched": 1, "changed": 1, "unchanged": 0,
                    "refused": {}, "additive": true
                })))
                .expect(1)
                .mount(&server)
                .await;
        }
        let client = client(&server);
        let expected = |action: &str| StatusChangeReport {
            action: action.to_owned(),
            matched: 1,
            changed: 1,
            unchanged: 0,
            refused: BTreeMap::new(),
        };
        assert_eq!(
            client
                .suspend_status_entry("key-1", &change())
                .await
                .unwrap(),
            expected("suspend")
        );
        assert_eq!(
            client
                .revoke_status_entry("key-1", &change())
                .await
                .unwrap(),
            expected("revoke")
        );
        assert_eq!(
            client
                .reinstate_status_entry("key-1", &change())
                .await
                .unwrap(),
            expected("reinstate")
        );
    }

    #[tokio::test]
    async fn invalid_inputs_are_refused_before_any_request() {
        let server = MockServer::start().await;
        let client = client(&server);
        for key in ["", "a b", &"k".repeat(129)] {
            assert_eq!(
                client
                    .suspend_status_entry(key, &change())
                    .await
                    .unwrap_err()
                    .kind(),
                "configuration"
            );
        }
        for (entry, case_reference, reason) in [
            ("short/1", "CASE-1", "lost-device"),
            ("AAAAAAAAAAAAAAAAAAAAAA/01", "CASE-1", "lost-device"),
            ("AAAAAAAAAAAAAAAAAAAAAA/2147483648", "CASE-1", "lost-device"),
            (ENTRY, "", "lost-device"),
            (ENTRY, "case\n1", "lost-device"),
            (ENTRY, "CASE-1", "Lost"),
        ] {
            let refused = StatusEntryChange::new(entry, case_reference, reason).unwrap_err();
            assert_eq!(refused.kind(), "configuration");
            assert!(!refused.to_string().contains("case\n1"));
        }
        for (cursor, limit) in [(Some(""), None), (None, Some(0)), (None, Some(101))] {
            assert_eq!(
                client
                    .pending_reinstatements(cursor, limit)
                    .await
                    .unwrap_err()
                    .kind(),
                "configuration"
            );
        }
        assert!(server.received_requests().await.unwrap().is_empty());
        assert!(!format!("{:?}", change()).contains("CASE-1"));
    }

    #[tokio::test]
    async fn the_pending_list_sends_the_callers_cursor_and_limit() {
        let server = MockServer::start().await;
        let item = serde_json::json!({
            "entry": ENTRY, "requirement": "urn:example:requirement",
            "sourceRevision": 3, "observedAt": "2026-01-01T00:00:00Z"
        });
        Mock::given(method("GET"))
            .and(path("/v1/operator/credential-status/pending"))
            .and(query_param("cursor", "next-1"))
            .and(query_param("limit", "2"))
            .respond_with(json_answer(serde_json::json!({"items": [item]})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/operator/credential-status/pending"))
            .respond_with(json_answer(
                serde_json::json!({"items": [item], "nextCursor": "next-1"}),
            ))
            .mount(&server)
            .await;
        let client = client(&server);
        let first = client.pending_reinstatements(None, None).await.unwrap();
        assert_eq!(first.next_cursor.as_deref(), Some("next-1"));
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests[0].url.query(), None);
        let second = client
            .pending_reinstatements(Some("next-1"), Some(2))
            .await
            .unwrap();
        assert_eq!(second.items[0].entry, ENTRY);
        assert_eq!(second.items[0].source_revision, 3);
        assert!(second.next_cursor.is_none());
    }

    #[tokio::test]
    async fn conflicts_and_refusals_are_invalid_requests_with_their_codes_and_are_sent_once() {
        let server = MockServer::start().await;
        let answers = [
            (
                409,
                "idempotency.key-reused",
                "Idempotency key was reused",
                "the idempotency key names another request",
            ),
            (
                409,
                "idempotency.in-progress",
                "Idempotent request is in progress",
                "a request under this idempotency key has not finished; repeat it later",
            ),
            (
                409,
                "credential-status.transition-refused",
                "Credential status change refused",
                "the entry's status does not allow this change; revocation is final",
            ),
            (
                404,
                "resource.not-found",
                "Requested resource was not found",
                "the requested resource was not found",
            ),
        ];
        let client = client(&server);
        for (status, code, title, detail) in answers {
            server.reset().await;
            Mock::given(method("POST"))
                .respond_with(problem(status, code, title, detail))
                .mount(&server)
                .await;
            let refused = client
                .revoke_status_entry("key-1", &change())
                .await
                .unwrap_err();
            assert_eq!(
                refused,
                EvidenceClientError::InvalidRequest {
                    status,
                    code: code.to_owned(),
                    trace_id: Some(TRACE_ID.to_owned()),
                }
            );
            let requests: Vec<Request> = server.received_requests().await.unwrap();
            assert_eq!(requests.len(), 1, "{code}");
        }
        server.reset().await;
        Mock::given(method("POST"))
            .respond_with(problem(
                503,
                "service.unavailable",
                "Service is unavailable",
                "the request could not be served",
            ))
            .mount(&server)
            .await;
        assert_eq!(
            client
                .suspend_status_entry("key-1", &change())
                .await
                .unwrap_err()
                .kind(),
            "unavailable"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
}

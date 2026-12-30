// SPDX-License-Identifier: Apache-2.0
//! Bounded machine client. Every mutation sends once. Keep the same key,
//! command ID and exact payload if an unavailable response is uncertain.

use crate::{
    decode,
    http::{COMMAND, LOOKUP, START, STATUS, WAKE},
    Admission, Command, Error, LookupOptions, LookupPage, Reference, Result, Status,
    MAX_LOOKUP_CURSOR,
};
use registry_platform_canonical_json::parse_json_strict;
use registry_platform_httpsec::{
    is_valid_idempotency_key, response_trace_id, single_header, ProblemDocument,
    ProblemDocumentError,
};
use registry_platform_httputil::{
    client::{
        build_client, BearerToken, OutboundOptions, ServiceBaseUrl, ServiceBaseUrlJoinError,
        DEFAULT_CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT,
    },
    read_bounded, validate_response_headers, PeerPolicy,
};
use registry_platform_yaml::LocalId;
use reqwest::{
    header::{AUTHORIZATION, CONTENT_TYPE},
    StatusCode,
};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::Value;
use url::Url;
use uuid::Uuid;

/// The status of a run with the most requests that a flow can make, where each
/// of them gave an access, and the result of that run.
const MAX_REPLY_BYTES: u64 = 4_194_304;

pub struct FlowClient {
    base: ServiceBaseUrl,
    client: reqwest::Client,
    peer: PeerPolicy,
}

// A partial or oversized reply cannot establish a mutation outcome. A
// transport error can also carry the private request URL.
fn unreadable_response(_unconfirmed: registry_platform_httputil::BoundedReadError) -> Error {
    Error::Unavailable
}

fn check_lookup(items: &[Status], paged: bool) -> Result<()> {
    if items.len() > crate::schedule::PAGE
        || items.iter().any(|s| {
            s.status_link != STATUS.replace("{run}", &s.run.to_string())
                || s.occurrences.is_some()
                || (paged && s.output.is_some())
        })
        || items
            .windows(2)
            .any(|p| (p[0].admitted_at, p[0].run) >= (p[1].admitted_at, p[1].run))
    {
        return Err(Error::Unavailable);
    }
    Ok(())
}

impl FlowClient {
    pub fn new(url: Url, peer: PeerPolicy) -> Result<Self> {
        let base = ServiceBaseUrl::new(url).map_err(|_invalid_service_url| Error::Invalid)?;
        let client = build_client(OutboundOptions {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            user_agent: Some("registry-flow"),
            trusted_root_certificates: None,
        })
        .map_err(|_client_setup_failed| Error::Invalid)?;
        Ok(Self { base, client, peer })
    }

    async fn request<T: DeserializeOwned>(
        &self,
        token: &BearerToken,
        path: &str,
        body: Option<&Value>,
        key: Option<&str>,
        expected: StatusCode,
    ) -> Result<T> {
        let url = self
            .base
            .join(path.trim_start_matches('/'))
            .map_err(|ServiceBaseUrlJoinError| Error::Invalid)?;
        let mut req = if let Some(value) = body {
            let bytes = serde_json::to_vec(value)?;
            decode(&bytes)?;
            self.client
                .post(url)
                .header(CONTENT_TYPE, "application/json")
                .body(bytes)
        } else {
            self.client.get(url)
        };
        if let Some(key) = key {
            if !is_valid_idempotency_key(key) {
                return Err(Error::IdempotencyKeyInvalid);
            }
            req = req.header("Idempotency-Key", key);
        }
        let response = req
            .header(AUTHORIZATION, token.authorization_header_value())
            .send()
            .await
            .map_err(|_may_quote_run_url| Error::Unavailable)?;
        validate_response_headers(response.headers(), self.peer)
            .map_err(|_untrusted_response_headers| Error::Unavailable)?;
        let status = response.status();
        if status == expected && expected == StatusCode::NO_CONTENT {
            let bytes = read_bounded(response, 1)
                .await
                .map_err(unreadable_response)?;
            if !bytes.is_empty() {
                return Err(Error::Unavailable);
            }
            return serde_json::from_value(Value::Null)
                .map_err(|_unexpected_empty_reply_type| Error::Unavailable);
        }
        let mime = single_header(response.headers(), "content-type")
            .map_err(|_ambiguous_content_type| Error::Unavailable)?
            .and_then(|v| v.split(';').next())
            .ok_or(Error::Unavailable)?;
        if status != expected {
            if mime != "application/problem+json" {
                return Err(Error::Unavailable);
            }
            let trace = response_trace_id(response.headers())
                .map_err(|_invalid_problem_trace| Error::Unavailable)?;
            let bytes = read_bounded(response, 8192)
                .await
                .map_err(unreadable_response)?;
            let problem = ProblemDocument::parse_exact(&bytes, 8192)
                .map_err(|ProblemDocumentError| Error::Unavailable)?;
            let error = match status.as_u16() {
                400 if key.is_some()
                    && problem.code == registry_platform_httpsec::IDEMPOTENCY_KEY_INVALID_CODE =>
                {
                    Error::IdempotencyKeyInvalid
                }
                400 => Error::Malformed,
                401 => Error::Unauthenticated,
                403 => Error::Denied,
                404 => Error::Missing,
                409 => Error::Conflict,
                422 if path == LOOKUP && problem.code == Error::PageRequired.to_string() => {
                    Error::PageRequired
                }
                422 => Error::Invalid,
                _ => Error::Unavailable,
            };
            // These refusals of a start share a status with a general one.
            let error = Error::START
                .into_iter()
                .find(|refusal| {
                    key.is_some()
                        && refusal.status() == status
                        && problem.code == refusal.to_string()
                })
                .unwrap_or(error);
            if problem.status != status.as_u16()
                || problem.trace_id != trace
                || problem.code != error.to_string()
                || problem.type_uri != format!("https://id.registrystack.org/problems/flow/{error}")
            {
                return Err(Error::Unavailable);
            }
            return Err(error);
        }
        if mime != "application/json" {
            return Err(Error::Unavailable);
        }
        let bytes = read_bounded(response, MAX_REPLY_BYTES)
            .await
            .map_err(unreadable_response)?;
        let reply = parse_json_strict(&bytes).map_err(|_malformed_peer_json| Error::Unavailable)?;
        serde_json::from_value(reply).map_err(|_may_quote_peer_data| Error::Unavailable)
    }

    pub async fn start(
        &self,
        token: &BearerToken,
        process: &str,
        key: &str,
        input: &Value,
    ) -> Result<Admission> {
        LocalId::new(process).map_err(|_invalid_process_id| Error::Invalid)?;
        let admission: Admission = self
            .request(
                token,
                &START.replace("{flow}", process),
                Some(input),
                Some(key),
                StatusCode::ACCEPTED,
            )
            .await?;
        if admission.status_link != STATUS.replace("{run}", &admission.run.to_string()) {
            return Err(Error::Unavailable);
        }
        Ok(admission)
    }
    pub async fn status(&self, token: &BearerToken, id: Uuid) -> Result<Status> {
        let status: Status = self
            .request(
                token,
                &STATUS.replace("{run}", &id.to_string()),
                None,
                None,
                StatusCode::OK,
            )
            .await?;
        if status.run != id {
            return Err(Error::Unavailable);
        }
        Ok(status)
    }
    pub async fn schedule_history(
        &self,
        token: &BearerToken,
        schedule: &str,
        before: Option<chrono::NaiveDate>,
    ) -> Result<crate::schedule::History> {
        let query = crate::http::ScheduleQuery {
            schedule_id: LocalId::new(schedule).map_err(|_invalid_schedule_id| Error::Invalid)?,
            before,
        };
        let page: crate::schedule::History = self
            .request(
                token,
                crate::http::SCHEDULE_HISTORY,
                Some(&serde_json::to_value(&query)?),
                None,
                StatusCode::OK,
            )
            .await?;
        if page.schedule_id != query.schedule_id
            || page.slots.len() > crate::schedule::PAGE
            || page
                .slots
                .first()
                .is_some_and(|s| before.is_some_and(|until| s.local_date >= until))
            || page
                .slots
                .windows(2)
                .any(|s| s[1].local_date >= s[0].local_date)
            || page
                .next_before
                .is_some_and(|date| page.slots.last().is_none_or(|s| s.local_date != date))
        {
            return Err(Error::Unavailable);
        }
        Ok(page)
    }
    pub async fn lookup(&self, token: &BearerToken, reference: &Reference) -> Result<Vec<Status>> {
        let items: Vec<Status> = self
            .request(
                token,
                LOOKUP,
                Some(&serde_json::to_value(reference)?),
                None,
                StatusCode::OK,
            )
            .await?;
        check_lookup(&items, false)?;
        Ok(items)
    }

    /// Read one live page. Pass the previous page's next_cursor unchanged.
    pub async fn lookup_page(
        &self,
        token: &BearerToken,
        reference: &Reference,
        cursor: Option<&str>,
    ) -> Result<LookupPage> {
        if cursor.is_some_and(|s| s.is_empty() || s.len() > MAX_LOOKUP_CURSOR) {
            return Err(Error::Invalid);
        }
        let mut request = serde_json::to_value(reference)?;
        request["page"] = serde_json::to_value(LookupOptions {
            cursor: cursor.map(str::to_owned),
        })?;
        let reply: Value = self
            .request(token, LOOKUP, Some(&request), None, StatusCode::OK)
            .await?;
        let items = reply["items"].as_array().ok_or(Error::Unavailable)?;
        if items.len() > crate::schedule::PAGE {
            return Err(Error::Unavailable);
        }
        let page = LookupPage::deserialize(&reply).map_err(|_invalid_page| Error::Unavailable)?;
        check_lookup(&page.items, true)?;
        // A summary is closed, unlike a single-run Status. Serde would
        // silently drop unknown members and explicit null output or details.
        for (raw, summary) in items.iter().zip(&page.items) {
            let fields = raw.as_object().ok_or(Error::Unavailable)?;
            let allowed = serde_json::to_value(summary)?;
            if fields.keys().any(|key| allowed.get(key).is_none()) {
                return Err(Error::Unavailable);
            }
        }
        if page.next_cursor.as_deref().is_some_and(|s| {
            s.is_empty()
                || s.len() > MAX_LOOKUP_CURSOR
                || Some(s) == cursor
                || page.items.is_empty()
        }) {
            return Err(Error::Unavailable);
        }
        Ok(page)
    }
    /// Hint that an accepted request may now have an owner result.
    pub async fn wake(&self, token: &BearerToken, id: Uuid, event_id: Uuid) -> Result<()> {
        self.request(
            token,
            &WAKE.replace("{run}", &id.to_string()),
            Some(&serde_json::json!({"eventId":event_id})),
            None,
            StatusCode::NO_CONTENT,
        )
        .await
    }

    pub async fn command(
        &self,
        token: &BearerToken,
        id: Uuid,
        command: &Command,
    ) -> Result<Status> {
        let status: Status = self
            .request(
                token,
                &COMMAND.replace("{run}", &id.to_string()),
                Some(&serde_json::to_value(command)?),
                None,
                StatusCode::OK,
            )
            .await?;
        if status.run != id {
            return Err(Error::Unavailable);
        }
        Ok(status)
    }
}

#[test]
fn the_status_of_the_largest_run_fits_in_one_reply() {
    use crate::{
        AnnouncedAccess, AnnouncedState, GivenAccess, OccurrenceDisposition, OccurrenceState,
        OccurrenceStatus, OccurrenceSummary,
    };
    let limit = registry_flow_core::Bounds::LIMITS.requests;
    let id = Uuid::max().to_string();
    let time = chrono::DateTime::from_timestamp_micros(2_113_944_720_123_456);
    let entry = OccurrenceStatus {
        step: Some("a".repeat(64)),
        state: OccurrenceState::Confirmed,
        disposition: Some(OccurrenceDisposition::Committed),
        next_action: None,
        document: None,
        access: Some(GivenAccess {
            document: id.clone(),
            grant: id,
            expiry: "2036-12-27T22:52:00.123456Z".into(),
        }),
        announced_access: Some(AnnouncedAccess {
            state: AnnouncedState::NotConfirmed,
            ended_at: time,
            sent_at: time,
            reported_at: time,
        }),
        cutoff: None,
    };
    let summary = OccurrenceSummary {
        by_state: Default::default(),
        by_disposition: Default::default(),
        details: (0..limit)
            .map(|key| (format!("hmac-sha256:{key:064x}"), entry.clone()))
            .collect(),
        unanswered: Default::default(),
    };
    let bytes = serde_json::to_vec(&summary).unwrap().len() as u64;
    // A result of its own size limit still fits beside it.
    assert!(bytes + crate::MAX_JSON_BYTES as u64 <= MAX_REPLY_BYTES);
}

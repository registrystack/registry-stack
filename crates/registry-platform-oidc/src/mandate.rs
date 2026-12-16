// SPDX-License-Identifier: Apache-2.0
//! Bounded mandate observations. The register owns the membership decision.
use chrono::{DateTime, Utc};
use registry_platform_httputil::{
    client::{PrivateKeyJwt, TokenProvider},
    read_bounded, validate_response_headers, BoundedReadError, PeerPolicy, ResponseHeaderError,
};
use registry_platform_yaml::LocalId;
use reqwest::{header, StatusCode};
use serde::{Deserialize, Serialize};
use std::{collections::VecDeque, fmt, sync::Arc, time::Duration};
use thiserror::Error;
use tokio::{sync::Mutex, time::Instant};
use uuid::Uuid;

mod config;
pub use config::{InvalidMandateCheckConfig, MandateCheckRegistry};

pub const MANDATE_CHECK_PATH: &str = "/v1/mandate-checks";
pub const MAX_REQUEST_BYTES: usize = 16 * 1024;
const BUDGET: Duration = Duration::from_secs(10);
const CACHE_CAPACITY: usize = 4096;
const MAX_CACHE_AGE: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum MandateBasis {
    PersonContext,
    ServiceStated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum MandateOperation {
    List,
    Read,
    Download,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MandateActor {
    pub issuer: String,
    pub subject: String,
}

impl fmt::Debug for MandateActor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MandateActor(<redacted>)")
    }
}

/// Register handlers must use [Self::parse] on the original body to enforce
/// the byte limit, duplicate-key check and cross-field rules.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MandateCheckRequest {
    pub basis: MandateBasis,
    pub actor: MandateActor,
    pub party: Uuid,
    pub mandate_source: LocalId,
    pub operation: MandateOperation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
}

impl fmt::Debug for MandateCheckRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MandateCheckRequest(<redacted>)")
    }
}

#[derive(Debug, Error)]
#[error("invalid mandate check request")]
pub struct InvalidMandateRequest;

impl MandateCheckRequest {
    /// Parse the bounded register body before checking source permission.
    /// A missing person context stays absent so the register can require it
    /// after authorization. Verification of a supplied token is separate.
    pub fn parse(bytes: &[u8]) -> Result<Self, InvalidMandateRequest> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(InvalidMandateRequest);
        }
        let json = registry_platform_crypto::parse_json_strict(bytes)
            .map_err(|_| InvalidMandateRequest)?;
        // Serde also accepts positional structs and alternate UUID spellings.
        if !json["actor"].is_object()
            || !json["basis"].is_string()
            || !json["operation"].is_string()
            || json.get("context").is_some_and(|value| !value.is_string())
        {
            return Err(InvalidMandateRequest);
        }
        let request = Self::deserialize(&json).map_err(|_| InvalidMandateRequest)?;
        if json["party"] != request.party.to_string() || !request.valid_shape() {
            return Err(InvalidMandateRequest);
        }
        Ok(request)
    }

    fn valid_shape(&self) -> bool {
        (self.basis == MandateBasis::PersonContext || self.context.is_none())
            && [&self.actor.issuer, &self.actor.subject]
                .iter()
                .all(|text| !text.trim().is_empty() && !text.chars().any(char::is_control))
    }
}

#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Mandate {
    pub record_id: Uuid,
    pub revision: i64,
    pub source: LocalId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy_age_seconds: Option<u64>,
}

impl fmt::Debug for Mandate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Mandate(<redacted>)")
    }
}

impl Mandate {
    fn current(&self) -> bool {
        self.valid_until.as_ref().is_none_or(|end| {
            end.as_bytes().get(10) == Some(&b'T')
                && (end.ends_with('Z') || end.ends_with("+00:00"))
                && DateTime::parse_from_rfc3339(end).is_ok_and(|time| time > Utc::now())
        })
    }
}

/// The two wire answers. An unavailable observation is never a wire refusal.
#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "outcome", rename_all = "lowercase", deny_unknown_fields)]
pub enum MandateCheckAnswer {
    Allowed { mandate: Mandate },
    Refused {},
}

#[derive(Debug, Eq, PartialEq)]
pub enum MandateCheckResult {
    Allowed(Mandate),
    Refused,
    Unavailable(UnavailableReason),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum UnavailableReason {
    CredentialUnavailable,
    RegisterUnreachable,
    RegisterTimeout,
    RegisterRejectedCredential,
    RegisterRejectedClient,
    RegisterRouteMissing,
    RegisterRejectedRequest,
    RegisterError,
    AnswerMalformed,
    DevelopmentPeer,
}

impl UnavailableReason {
    /// The value-free reason for an operator's refusal note.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CredentialUnavailable => "credential-unavailable",
            Self::RegisterUnreachable => "register-unreachable",
            Self::RegisterTimeout => "register-timeout",
            Self::RegisterRejectedCredential => "register-rejected-credential",
            Self::RegisterRejectedClient => "register-rejected-client",
            Self::RegisterRouteMissing => "register-route-missing",
            Self::RegisterRejectedRequest => "register-rejected-request",
            Self::RegisterError => "register-error",
            Self::AnswerMalformed => "answer-malformed",
            Self::DevelopmentPeer => "development-peer",
        }
    }
}

impl fmt::Display for UnavailableReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// The caller verifies the context on every request. Never retain the token.
#[derive(PartialEq, Eq)]
struct CacheKey {
    party: Uuid,
    register: LocalId,
    issuer: String,
    subject: String,
    source: LocalId,
    operation: MandateOperation,
    basis: MandateBasis,
}

impl CacheKey {
    fn new(register: &LocalId, request: &MandateCheckRequest) -> Self {
        Self {
            party: request.party,
            register: register.clone(),
            issuer: request.actor.issuer.clone(),
            subject: request.actor.subject.clone(),
            source: request.mandate_source.clone(),
            operation: request.operation,
            basis: request.basis,
        }
    }
}

struct CachedMandate {
    key: CacheKey,
    started: Instant,
    mandate: Mandate,
}

#[derive(Default)]
struct MandateCache {
    entries: VecDeque<CachedMandate>,
}

impl MandateCache {
    fn get(&mut self, key: &CacheKey) -> Option<Mandate> {
        let index = self.entries.iter().position(|entry| &entry.key == key)?;
        let entry = &self.entries[index];
        if entry.started.elapsed() >= MAX_CACHE_AGE || !entry.mandate.current() {
            self.entries.remove(index);
            return None;
        }
        Some(entry.mandate.clone())
    }

    fn insert(&mut self, key: CacheKey, mandate: &Mandate, started: Instant) {
        // Concurrent misses can finish out of order. Keep the later observation.
        if let Some(index) = self.entries.iter().position(|entry| entry.key == key) {
            if self.entries[index].started >= started {
                return;
            }
            self.entries.remove(index);
        }
        if self.entries.len() == CACHE_CAPACITY {
            self.entries.pop_front();
        }
        self.entries.push_back(CachedMandate {
            key,
            started,
            mandate: mandate.clone(),
        });
    }
}

pub struct MandateCheckClient {
    register_id: LocalId,
    url: reqwest::Url,
    token: PrivateKeyJwt,
    http: reqwest::Client,
    peer_policy: PeerPolicy,
    cache: Arc<Mutex<MandateCache>>,
}

impl fmt::Debug for MandateCheckClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MandateCheckClient(<configured>)")
    }
}

impl MandateCheckClient {
    pub fn register_id(&self) -> &LocalId {
        &self.register_id
    }

    /// Pass the same start instant for all sources checked in one admission.
    /// Credential acquisition and response consumption share that budget.
    /// Verify the context before every call, including possible cache hits.
    pub async fn check(
        &self,
        request: &MandateCheckRequest,
        started: Instant,
    ) -> MandateCheckResult {
        let started = started.min(Instant::now());
        let Some(remaining) = BUDGET
            .checked_sub(started.elapsed())
            .filter(|d| !d.is_zero())
        else {
            return MandateCheckResult::Unavailable(UnavailableReason::RegisterTimeout);
        };
        match tokio::time::timeout(remaining, self.observe(request, started)).await {
            Ok(Ok(MandateCheckAnswer::Allowed { mandate })) => MandateCheckResult::Allowed(mandate),
            Ok(Ok(MandateCheckAnswer::Refused {})) => MandateCheckResult::Refused,
            Ok(Err(reason)) => MandateCheckResult::Unavailable(reason),
            Err(_) => MandateCheckResult::Unavailable(UnavailableReason::RegisterTimeout),
        }
    }

    async fn observe(
        &self,
        request: &MandateCheckRequest,
        started: Instant,
    ) -> Result<MandateCheckAnswer, UnavailableReason> {
        use UnavailableReason::*;
        if !request.valid_shape()
            || (request.basis == MandateBasis::PersonContext && request.context.is_none())
        {
            return Err(RegisterRejectedRequest);
        }
        let body = serde_json::to_vec(request).map_err(|_| RegisterRejectedRequest)?;
        if body.len() > MAX_REQUEST_BYTES {
            return Err(RegisterRejectedRequest);
        }
        let key = CacheKey::new(&self.register_id, request);
        if let Some(mandate) = self.cache.lock().await.get(&key) {
            return Ok(MandateCheckAnswer::Allowed { mandate });
        }
        let token = self
            .token
            .bearer_token()
            .await
            .map_err(|_| CredentialUnavailable)?;
        let response = self
            .http
            .post(self.url.clone())
            .header(header::AUTHORIZATION, token.authorization_header_value())
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|error| {
                if error.is_timeout() && !error.is_connect() {
                    RegisterTimeout
                } else {
                    RegisterUnreachable
                }
            })?;
        validate_response_headers(response.headers(), self.peer_policy).map_err(
            |error| match error {
                ResponseHeaderError::DevelopmentPeer => DevelopmentPeer,
                _ => AnswerMalformed,
            },
        )?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::UNAUTHORIZED => return Err(RegisterRejectedCredential),
            StatusCode::FORBIDDEN => return Err(RegisterRejectedClient),
            StatusCode::NOT_FOUND => return Err(RegisterRouteMissing),
            StatusCode::BAD_REQUEST
            | StatusCode::PAYLOAD_TOO_LARGE
            | StatusCode::UNSUPPORTED_MEDIA_TYPE
            | StatusCode::UNPROCESSABLE_ENTITY => return Err(RegisterRejectedRequest),
            _ => return Err(RegisterError),
        }
        let mut types = response.headers().get_all(header::CONTENT_TYPE).iter();
        if types
            .next()
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_none_or(|value| !value.trim().eq_ignore_ascii_case("application/json"))
            || types.next().is_some()
        {
            return Err(AnswerMalformed);
        }
        let bytes = read_bounded(response, 64 * 1024)
            .await
            .map_err(|error| match error {
                BoundedReadError::Transport(error) if error.is_timeout() => RegisterTimeout,
                _ => AnswerMalformed,
            })?;
        let answer = MandateCheckAnswer::parse(&bytes, &request.mandate_source)?;
        if let MandateCheckAnswer::Allowed { mandate } = &answer {
            self.cache.lock().await.insert(key, mandate, started);
        }
        Ok(answer)
    }
}

impl MandateCheckAnswer {
    fn parse(bytes: &[u8], source: &LocalId) -> Result<Self, UnavailableReason> {
        use UnavailableReason::AnswerMalformed;
        let json =
            registry_platform_crypto::parse_json_strict(bytes).map_err(|_| AnswerMalformed)?;
        if let Some(mandate) = json.get("mandate") {
            if !mandate.is_object()
                || ["validUntil", "copyAgeSeconds"]
                    .iter()
                    .any(|field| mandate.get(field).is_some_and(serde_json::Value::is_null))
            {
                return Err(AnswerMalformed);
            }
        }
        let answer = serde_json::from_value(json).map_err(|_| AnswerMalformed)?;
        if let MandateCheckAnswer::Allowed { mandate } = &answer {
            if mandate.revision <= 0 || &mandate.source != source || !mandate.current() {
                return Err(AnswerMalformed);
            }
        }
        Ok(answer)
    }
}

#[test]
fn mandate_outage_notes_match_the_displayed_reasons() {
    use UnavailableReason::*;
    for (reason, label) in [
        (CredentialUnavailable, "credential-unavailable"),
        (RegisterUnreachable, "register-unreachable"),
        (RegisterTimeout, "register-timeout"),
        (RegisterRejectedCredential, "register-rejected-credential"),
        (RegisterRejectedClient, "register-rejected-client"),
        (RegisterRouteMissing, "register-route-missing"),
        (RegisterRejectedRequest, "register-rejected-request"),
        (RegisterError, "register-error"),
        (AnswerMalformed, "answer-malformed"),
        (DevelopmentPeer, "development-peer"),
    ] {
        let note: &'static str = reason.as_str();
        assert_eq!(note, label);
        assert_eq!(reason.to_string(), note);
    }
}

#[cfg(test)]
mod tests;

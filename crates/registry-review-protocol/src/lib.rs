//! Runtime-free wire contract between review producers and review providers.
//!
//! This crate deliberately contains no policy evaluator, persistence, HTTP
//! client, source adapter, credential, or business-operation implementation.

use std::fmt;

mod closure;
pub use closure::*;
mod group;
pub use group::*;
mod returns;
pub use returns::*;
mod work;
pub use work::*;
mod timed;
pub use timed::*;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const MAXIMUM_CANONICAL_CREATE_BYTES: usize = 96 * 1024;
pub const MAXIMUM_IDENTIFIER_BYTES: usize = 128;
pub const MAXIMUM_REFERENCE_BYTES: usize = 256;
const MAXIMUM_TITLE_BYTES: usize = 1024;
pub const MAXIMUM_CONTEXT_BYTES: usize = 64 * 1024;
pub const MAXIMUM_RESULT_BYTES: usize = 16 * 1024;
/// Upper bound for the reason a decision gives the subject's owner, matching
/// the bound Casework keeps on the private reason a reviewer records.
pub const MAXIMUM_PUBLIC_REASON_BYTES: usize = 2_000;
pub const MAXIMUM_JSON_DEPTH: usize = 32;
pub const MAXIMUM_JSON_NODES: usize = 4096;
pub const MAXIMUM_PORTABLE_JSON_INTEGER: u64 = 9_007_199_254_740_991;
pub const REVIEW_REQUESTS_PATH: &str = "/v1/review-requests";
/// Read the retained acceptance after losing the original create response.
/// Requires the original idempotency key and exact submission digest.
pub const REVIEW_SUBMISSION_ACCEPTANCE_PATH: &str = "/v1/review-submissions/acceptance";
pub const REVIEW_SUBMISSION_DIGEST_HEADER: &str = "registry-review-submission-digest";
pub const REVIEW_RESULTS_FEED_PATH: &str = "/v1/review-results";
pub const REVIEW_COMPLETIONS_PATH: &str = "/v1/review-completions";
pub const REVIEW_ASKS_FEED_PATH: &str = "/v1/review-asks";
/// Upper bound on the kinds of reply one ask can request.
pub const MAXIMUM_ASK_WANTS: usize = 8;
/// The most input names one resubmission may report as changed.
pub const MAXIMUM_CHANGED_INPUTS: usize = 256;
/// The problem code of the 409 a provider returns when an ask is no longer
/// open. Any other 409 on the answer call is a different refusal.
pub const REVIEW_ASK_NOT_OPEN_PROBLEM: &str = "review.ask-not-open";
/// Authenticated producer identity on successful create/recovery responses.
/// One ASCII identifier of at most 128 bytes; never an identity inferred from a digest.
pub const REVIEW_PRODUCER_HEADER: &str = "registry-review-producer";
pub const ACCESS_PROFILE_QUERY_PARAM: &str = "accessProfile";
pub const REVIEW_VALIDATION_PATH_HEADER: &str = "registry-review-validation-path";
pub const REVIEW_VALIDATION_REASON_HEADER: &str = "registry-review-validation-reason";

#[must_use]
pub fn review_request_path(request_id: Uuid) -> String {
    format!("{REVIEW_REQUESTS_PATH}/{request_id}")
}

#[must_use]
pub fn review_result_path(request_id: Uuid) -> String {
    format!("{}/{request_id}/result", REVIEW_REQUESTS_PATH)
}

#[must_use]
pub fn review_cancel_path(request_id: Uuid) -> String {
    format!("{}/{request_id}/cancel", REVIEW_REQUESTS_PATH)
}

#[must_use]
pub fn review_ask_path(request_id: Uuid, ask_id: Uuid) -> String {
    format!("{}/{request_id}/asks/{ask_id}", REVIEW_REQUESTS_PATH)
}

#[must_use]
pub fn review_ask_answer_path(request_id: Uuid, ask_id: Uuid) -> String {
    format!("{}/answer", review_ask_path(request_id, ask_id))
}

#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ContentDigest(String);

#[cfg(feature = "schema")]
impl schemars::JsonSchema for ContentDigest {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ContentDigest".into()
    }
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({"type":"string","pattern":"^sha256:[0-9a-f]{64}$","minLength":71,"maxLength":71})
    }
}

impl ContentDigest {
    pub fn parse(value: &str) -> Result<Self, ProtocolError> {
        let suffix = value.strip_prefix("sha256:").ok_or(ProtocolError::Digest)?;
        if suffix.len() != 64
            || suffix
                .bytes()
                .any(|byte| !byte.is_ascii_digit() && !(b'a'..=b'f').contains(&byte))
        {
            return Err(ProtocolError::Digest);
        }
        Ok(Self(value.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn for_bytes(bytes: &[u8]) -> Self {
        let digest = Sha256::digest(bytes);
        let mut value = String::with_capacity(71);
        value.push_str("sha256:");
        for byte in digest {
            use std::fmt::Write as _;
            write!(&mut value, "{byte:02x}").expect("writing to a String cannot fail");
        }
        Self(value)
    }
}

impl fmt::Debug for ContentDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("ContentDigest")
            .field(&self.0)
            .finish()
    }
}

impl fmt::Display for ContentDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Serialize for ContentDigest {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ContentDigest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::parse(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

pub type SubmissionDigest = ContentDigest;

/// A producer-visible, policy-authored description of review progress.
///
/// The code is deliberately opaque to the shared protocol. Providers map it
/// to applicant language without exposing internal stage identifiers.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ReviewProgressCode(String);

#[cfg(feature = "schema")]
impl schemars::JsonSchema for ReviewProgressCode {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ReviewProgressCode".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type":"string",
            "pattern":"^[a-z][a-z0-9_-]{0,63}$",
            "minLength":1,
            "maxLength":64
        })
    }
}

impl ReviewProgressCode {
    pub fn parse(value: &str) -> Result<Self, ProtocolError> {
        let mut bytes = value.bytes();
        if value.len() > 64
            || !bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
            || bytes.any(|byte| {
                !byte.is_ascii_lowercase() && !byte.is_ascii_digit() && byte != b'_' && byte != b'-'
            })
        {
            return Err(ProtocolError::ProgressCode);
        }
        Ok(Self(value.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ReviewProgressCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("ReviewProgressCode")
            .field(&self.0)
            .finish()
    }
}

impl fmt::Display for ReviewProgressCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl Serialize for ReviewProgressCode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ReviewProgressCode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::parse(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SubjectBinding {
    pub source: String,
    #[serde(rename = "type")]
    pub subject_type: String,
    pub id: String,
    pub version: String,
    pub digest: ContentDigest,
}

impl SubjectBinding {
    pub fn check(&self) -> Result<(), ProtocolError> {
        for value in [&self.source, &self.subject_type, &self.id, &self.version] {
            check_bounded_text(value, MAXIMUM_IDENTIFIER_BYTES)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyBinding {
    pub id: String,
    pub version: String,
    pub digest: ContentDigest,
}

/// Select the trusted provider's current policy, or require one exact binding.
/// The selector stays in the submission identity; acceptance records the concrete binding.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", schemars(extend("dependentRequired" = {"version": ["digest"], "digest": ["version"]})))]
pub struct PolicySelection {
    pub id: String,
    #[serde(
        default,
        deserialize_with = "deserialize_present_pin",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub version: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_present_pin",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "ContentDigest"))]
    pub digest: Option<ContentDigest>,
}

fn deserialize_present_pin<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

impl PolicySelection {
    pub fn current(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            version: None,
            digest: None,
        }
    }

    pub fn check(&self) -> Result<(), ProtocolError> {
        check_bounded_text(&self.id, MAXIMUM_IDENTIFIER_BYTES)?;
        match (&self.version, &self.digest) {
            (None, None) => Ok(()),
            (Some(version), Some(_)) => check_bounded_text(version, MAXIMUM_IDENTIFIER_BYTES),
            _ => Err(ProtocolError::PolicySelection),
        }
    }

    /// An omitted pin delegates version selection, never policy identity or authority.
    pub fn matches(&self, binding: &PolicyBinding) -> bool {
        self.check().is_ok()
            && binding.check().is_ok()
            && self.id == binding.id
            && match (&self.version, &self.digest) {
                (None, None) => true,
                (Some(version), Some(digest)) => {
                    version == &binding.version && digest == &binding.digest
                }
                _ => false,
            }
    }
}

impl From<PolicyBinding> for PolicySelection {
    fn from(binding: PolicyBinding) -> Self {
        Self {
            id: binding.id,
            version: Some(binding.version),
            digest: Some(binding.digest),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HumanIdentity {
    pub issuer: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    #[cfg_attr(feature = "schema", schemars(required))]
    pub principal_claim: String,
    pub subject: String,
}

impl<'de> Deserialize<'de> for HumanIdentity {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            issuer: String,
            #[serde(default)]
            principal_claim: String,
            subject: String,
        }

        let wire = Wire::deserialize(deserializer)?;
        Ok(Self {
            issuer: wire.issuer,
            principal_claim: wire.principal_claim,
            subject: wire.subject,
        })
    }
}

impl HumanIdentity {
    pub fn check(&self) -> Result<(), ProtocolError> {
        check_bounded_text(&self.issuer, MAXIMUM_REFERENCE_BYTES)?;
        check_bounded_text(&self.principal_claim, MAXIMUM_IDENTIFIER_BYTES)?;
        check_bounded_text(&self.subject, MAXIMUM_REFERENCE_BYTES)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceContextBinding {
    pub reference: String,
}

impl SourceContextBinding {
    pub fn check(&self) -> Result<(), ProtocolError> {
        check_bounded_text(&self.reference, MAXIMUM_REFERENCE_BYTES)
    }
}

impl PolicyBinding {
    pub fn check(&self) -> Result<(), ProtocolError> {
        check_bounded_text(&self.id, MAXIMUM_IDENTIFIER_BYTES)?;
        check_bounded_text(&self.version, MAXIMUM_IDENTIFIER_BYTES)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(
    tag = "mode",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ReviewContext {
    Submitted {
        #[cfg_attr(feature="schema",schemars(with="serde_json::Map<String,Value>",extend("x-maximum-canonical-bytes"=MAXIMUM_CONTEXT_BYTES,"x-maximum-json-depth"=MAXIMUM_JSON_DEPTH,"x-maximum-json-nodes"=MAXIMUM_JSON_NODES)))]
        snapshot: Value,
    },
    CurrentSource {
        binding: SourceContextBinding,
    },
}

impl ReviewContext {
    pub fn check(&self) -> Result<(), ProtocolError> {
        match self {
            Self::Submitted { snapshot } => {
                if !snapshot.is_object() {
                    return Err(ProtocolError::ContextShape);
                }
                if canonical_bytes(snapshot)?.len() > MAXIMUM_CONTEXT_BYTES {
                    return Err(ProtocolError::ContextTooLarge);
                }
            }
            Self::CurrentSource { binding } => binding.check()?,
        }
        Ok(())
    }
}

/// The piece of a producer's work a request is for: one step of one procedure,
/// asked in one round. Procedures that share a policy ask about the same
/// subject without replacing each other's requests. On an unchanged version
/// and digest, only a higher round can replace a request. To replace work on
/// a different version, use an increasing, positive u64 revision in canonical
/// decimal. Arrival time does not establish order. Recovery is unaffected.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewWork {
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = MAXIMUM_IDENTIFIER_BYTES), regex(pattern = r"^[^\u0000-\u001F\u007F-\u009F]+$"), extend("x-maximum-utf8-bytes" = MAXIMUM_IDENTIFIER_BYTES)))]
    pub procedure: String,
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = MAXIMUM_IDENTIFIER_BYTES), regex(pattern = r"^[^\u0000-\u001F\u007F-\u009F]+$"), extend("x-maximum-utf8-bytes" = MAXIMUM_IDENTIFIER_BYTES)))]
    pub step: String,
    /// A request that leaves the round out means round 1, and has the same
    /// submission digest as one that names it.
    #[serde(default = "first_work_round")]
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = u32::MAX)))]
    pub round: u32,
}

const fn first_work_round() -> u32 {
    1
}

impl ReviewWork {
    pub fn check(&self) -> Result<(), ProtocolError> {
        for value in [&self.procedure, &self.step] {
            check_bounded_text(value, MAXIMUM_IDENTIFIER_BYTES).map_err(|_| ProtocolError::Work)?;
        }
        if self.round == 0 {
            return Err(ProtocolError::Work);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", schemars(extend("dependentRequired" = {"comparedSubmissionDigest": ["changedInputs"]})))]
pub struct ReviewCreateRequest {
    pub policy: PolicySelection,
    pub subject: SubjectBinding,
    pub requester_reference: String,
    /// Static producer-authored text, safe for every reviewer eligible for the task.
    #[serde(
        default,
        deserialize_with = "deserialize_present_title",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "String", length(min = 1, max = MAXIMUM_TITLE_BYTES), regex(pattern = r"^[^\u0000-\u001F\u007F-\u009F]+$"), extend("x-maximum-utf8-bytes" = MAXIMUM_TITLE_BYTES)))]
    pub title: Option<String>,
    /// When the producer's work was first submitted for review. A corrected
    /// version keeps it, so the provider can order its queue by it. It is the
    /// producer's word: a provider bounds it by its own receipt time and
    /// starts no deadline from it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_submitted_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiator: Option<HumanIdentity>,
    /// On a resubmission, the names of the inputs whose values differ from
    /// the version reviewed before, never the values. Absent when the
    /// producer does not report them; an empty list says no input changed.
    #[serde(
        default,
        deserialize_with = "deserialize_present_names",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "Vec<String>",
            length(max = MAXIMUM_CHANGED_INPUTS),
            extend("uniqueItems" = true)
        )
    )]
    pub changed_inputs: Option<Vec<String>>,
    /// The submission digest the provider returned for the exact earlier
    /// submission that `changedInputs` compares with. Without it, the provider
    /// cannot tell which earlier review the names refer to. Valid only beside
    /// `changedInputs`.
    #[serde(
        default,
        deserialize_with = "deserialize_present_pin",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "ContentDigest"))]
    pub compared_submission_digest: Option<SubmissionDigest>,
    /// The piece of the producer's work this request is for. Requests that
    /// name different procedures or steps, and requests with and without this
    /// member, never replace or resume each other.
    #[serde(
        default,
        deserialize_with = "deserialize_present_pin",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "ReviewWork"))]
    pub work: Option<ReviewWork>,
    pub context: ReviewContext,
    #[serde(
        default,
        deserialize_with = "deserialize_present_value",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature="schema",schemars(with="serde_json::Map<String,Value>",extend("x-maximum-canonical-bytes"=MAXIMUM_RESULT_BYTES)))]
    pub result_constraints: Option<Value>,
}

/// Preserve an explicitly present JSON `null` so semantic validation can
/// reject it as a non-object instead of treating it like an omitted field.
fn deserialize_present_value<'de, D>(deserializer: D) -> Result<Option<Value>, D::Error>
where
    D: Deserializer<'de>,
{
    Value::deserialize(deserializer).map(Some)
}

fn deserialize_present_names<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Vec::<String>::deserialize(deserializer).map(Some)
}

fn deserialize_present_title<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

impl ReviewCreateRequest {
    pub fn check(&self) -> Result<(), ProtocolError> {
        self.policy.check()?;
        check_bounded_text(&self.requester_reference, MAXIMUM_REFERENCE_BYTES)?;
        if self.title.as_ref().is_some_and(|title| {
            title.is_empty()
                || title.len() > MAXIMUM_TITLE_BYTES
                || title.chars().any(char::is_control)
        }) {
            return Err(ProtocolError::Text);
        }
        if let Some(initiator) = &self.initiator {
            initiator.check()?;
        }
        if let Some(names) = &self.changed_inputs {
            let distinct = names
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == names.len();
            if names.len() > MAXIMUM_CHANGED_INPUTS
                || !distinct
                || names
                    .iter()
                    .any(|name| check_bounded_text(name, MAXIMUM_IDENTIFIER_BYTES).is_err())
            {
                return Err(ProtocolError::ChangedInputs);
            }
        } else if self.compared_submission_digest.is_some() {
            return Err(ProtocolError::ComparedSubmission);
        }
        if let Some(work) = &self.work {
            work.check()?;
        }
        self.subject.check()?;
        self.context.check()?;
        if let Some(constraints) = &self.result_constraints {
            if !constraints.is_object() {
                return Err(ProtocolError::ResultShape);
            }
            if canonical_bytes(constraints)?.len() > MAXIMUM_RESULT_BYTES {
                return Err(ProtocolError::ResultTooLarge);
            }
        }
        if canonical_bytes(self)?.len() > MAXIMUM_CANONICAL_CREATE_BYTES {
            return Err(ProtocolError::CreateTooLarge);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SubmissionIdentity<'a, T = ReviewCreateRequest> {
    pub producer: &'a str,
    pub source_namespace: &'a str,
    pub request: &'a T,
}

pub fn submission_digest(
    producer: &str,
    source_namespace: &str,
    request: &ReviewCreateRequest,
) -> Result<SubmissionDigest, ProtocolError> {
    request.check()?;
    digest_submission(producer, source_namespace, request)
}

fn digest_submission<T: Serialize>(
    producer: &str,
    source_namespace: &str,
    request: &T,
) -> Result<SubmissionDigest, ProtocolError> {
    check_bounded_text(producer, MAXIMUM_IDENTIFIER_BYTES)?;
    check_bounded_text(source_namespace, MAXIMUM_IDENTIFIER_BYTES)?;
    let bytes = canonical_bytes(&SubmissionIdentity {
        producer,
        source_namespace,
        request,
    })?;
    Ok(ContentDigest::for_bytes(&bytes))
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewRequestAccepted {
    pub request_id: Uuid,
    pub subject: SubjectBinding,
    pub policy: PolicyBinding,
    pub submission_digest: SubmissionDigest,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ReviewRequestLifecycle {
    Reviewing,
    Approved,
    Rejected,
    ChangesRequested,
    Answered,
    Cancelled,
    Superseded,
    Expired,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewRequestView {
    pub request_id: Uuid,
    pub subject: SubjectBinding,
    pub policy: PolicyBinding,
    pub submission_digest: SubmissionDigest,
    pub requester_reference: String,
    pub lifecycle: ReviewRequestLifecycle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress_code: Option<ReviewProgressCode>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ReviewResultStatus {
    Approved,
    Rejected,
    ChangesRequested,
    Answered,
    Cancelled,
    Superseded,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewResult<S = ReviewResultStatus> {
    pub result_id: Uuid,
    pub request_id: Uuid,
    pub subject: SubjectBinding,
    pub policy: PolicyBinding,
    pub submission_digest: SubmissionDigest,
    pub status: S,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    /// Text the decision gives for release to the subject's owner. It is
    /// distinct from the reviewer's private reason, which never leaves
    /// Casework.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature="schema",schemars(length(min=1,max=MAXIMUM_PUBLIC_REASON_BYTES),extend("x-maximum-utf8-bytes"=MAXIMUM_PUBLIC_REASON_BYTES)))]
    pub public_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature="schema",schemars(with="serde_json::Map<String,Value>",extend("x-maximum-canonical-bytes"=MAXIMUM_RESULT_BYTES)))]
    pub result: Option<Value>,
    pub completed_at: DateTime<Utc>,
    pub available_until: DateTime<Utc>,
}

impl<S: Copy + Into<TimedReviewResultStatus>> ReviewResult<S> {
    pub fn check(&self) -> Result<(), ProtocolError> {
        self.check_with_approval_form(None)
    }

    /// Structured approval is opt-in. The pin must be the configured form
    /// policy, independently known to the consumer before reading a response.
    /// The caller still checks the policy-specific schema and field grants.
    pub fn check_with_approval_form(
        &self,
        form: Option<&PolicyBinding>,
    ) -> Result<(), ProtocolError> {
        // A nil result identifier cannot anchor the unique stored result a
        // later reconciliation or duplicate feed entry correlates against.
        if self.result_id.is_nil() {
            return Err(ProtocolError::Identifier);
        }
        self.subject.check()?;
        self.policy.check()?;
        if self.available_until <= self.completed_at {
            return Err(ProtocolError::Availability);
        }
        if let Some(outcome) = &self.outcome {
            check_bounded_text(outcome, MAXIMUM_IDENTIFIER_BYTES)?;
        }
        if let Some(public_reason) = &self.public_reason {
            check_public_reason(public_reason)?;
        }
        if let Some(result) = &self.result {
            if !result.is_object() {
                return Err(ProtocolError::ResultShape);
            }
            if canonical_bytes(result)?.len() > MAXIMUM_RESULT_BYTES {
                return Err(ProtocolError::ResultTooLarge);
            }
        }
        // Every decided status names the policy outcome that settled it; a
        // closed request was never decided, so it carries no decision text.
        use TimedReviewResultStatus::{Expired, Review};
        match self.status.into() {
            Expired | Review(ReviewResultStatus::Cancelled | ReviewResultStatus::Superseded)
                if self.outcome.is_some()
                    || self.public_reason.is_some()
                    || self.result.is_some() =>
            {
                Err(ProtocolError::TerminalPayload)
            }
            Review(ReviewResultStatus::Approved)
                if self.result.is_some() && form != Some(&self.policy) =>
            {
                Err(ProtocolError::TerminalPayload)
            }
            Review(
                ReviewResultStatus::Approved
                | ReviewResultStatus::Rejected
                | ReviewResultStatus::ChangesRequested
                | ReviewResultStatus::Answered,
            ) if self.outcome.is_none() => Err(ProtocolError::TerminalPayload),
            _ => Ok(()),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewResultFeedEntry {
    pub event_id: Uuid,
    pub request_id: Uuid,
    pub result_id: Uuid,
    pub completed_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewResultFeedPage {
    pub items: Vec<ReviewResultFeedEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<Uuid>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReviewResultLookup {
    Available,
    Pending,
    ConcealedOrUnknown,
    Expired,
}

impl ReviewResultLookup {
    pub fn from_status(status: u16) -> Result<Self, ProtocolError> {
        match status {
            200 => Ok(Self::Available),
            202 => Ok(Self::Pending),
            404 => Ok(Self::ConcealedOrUnknown),
            410 => Ok(Self::Expired),
            _ => Err(ProtocolError::UnexpectedResultStatus),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewCancelRequest {
    pub subject: SubjectBinding,
    pub reason: String,
}

impl ReviewCancelRequest {
    pub fn check(&self) -> Result<(), ProtocolError> {
        self.subject.check()?;
        check_bounded_text(&self.reason, MAXIMUM_REFERENCE_BYTES)
    }
}

/// What a reviewer's ask requests from the subject's owner.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ReviewAskWant {
    // Struct variants, because serde does not enforce `deny_unknown_fields`
    // on the unit variants of an internally tagged enum.
    Answer {},
    Document {},
    Form {
        #[serde(deserialize_with = "deserialize_form_id")]
        #[cfg_attr(
            feature = "schema",
            schemars(regex(pattern = "^[a-z][a-z0-9_-]{0,63}$"))
        )]
        form: String,
    },
}

fn deserialize_form_id<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<String, D::Error> {
    let form = String::deserialize(deserializer)?;
    if valid_form_id(&form) {
        Ok(form)
    } else {
        Err(serde::de::Error::custom("invalid form identifier"))
    }
}

fn valid_form_id(form: &str) -> bool {
    let mut bytes = form.bytes();
    form.len() <= 64
        && bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
        && bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ReviewAskState {
    Open,
    Answered,
    Expired,
    Closed,
}

/// A reviewer's request for more from the subject's owner. The provider owns
/// the ask; the producer reads it and reports only that it was answered.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewAsk {
    pub ask_id: Uuid,
    pub request_id: Uuid,
    pub subject: SubjectBinding,
    #[cfg_attr(feature="schema",schemars(length(min=1,max=MAXIMUM_PUBLIC_REASON_BYTES),extend("x-maximum-utf8-bytes"=MAXIMUM_PUBLIC_REASON_BYTES)))]
    pub text: String,
    #[cfg_attr(
        feature = "schema",
        schemars(length(max = MAXIMUM_ASK_WANTS), extend("uniqueItems" = true))
    )]
    pub wants: Vec<ReviewAskWant>,
    pub asked_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub due_at: Option<DateTime<Utc>>,
    pub state: ReviewAskState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answered_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<DateTime<Utc>>,
}

impl ReviewAsk {
    pub fn check(&self) -> Result<(), ProtocolError> {
        if self.ask_id.is_nil() || self.request_id.is_nil() {
            return Err(ProtocolError::Identifier);
        }
        self.subject.check()?;
        check_public_reason(&self.text)?;
        let distinct = self
            .wants
            .iter()
            .enumerate()
            .all(|(index, want)| !self.wants[..index].contains(want));
        if self.wants.len() > MAXIMUM_ASK_WANTS || !distinct {
            return Err(ProtocolError::AskWants);
        }
        if self.due_at.is_some_and(|due_at| due_at <= self.asked_at) {
            return Err(ProtocolError::AskTimes);
        }
        let closes = matches!(self.state, ReviewAskState::Expired | ReviewAskState::Closed);
        if self.answered_at.is_some() != (self.state == ReviewAskState::Answered)
            || self.closed_at.is_some() != closes
        {
            return Err(ProtocolError::AskTimes);
        }
        if self
            .answered_at
            .into_iter()
            .chain(self.closed_at)
            .any(|at| at < self.asked_at)
        {
            return Err(ProtocolError::AskTimes);
        }
        // An ask expires only once its due time has passed.
        if self.state == ReviewAskState::Expired
            && !matches!((self.due_at, self.closed_at), (Some(due), Some(closed)) if closed >= due)
        {
            return Err(ProtocolError::AskTimes);
        }
        Ok(())
    }
}

/// Announces that an ask was opened, answered, expired or closed. The
/// producer reads the ask next.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewAskFeedEntry {
    pub event_id: Uuid,
    pub request_id: Uuid,
    pub ask_id: Uuid,
    pub changed_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewAskFeedPage {
    pub items: Vec<ReviewAskFeedEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<Uuid>,
}

/// The producer's report that the subject's owner answered an ask. It carries
/// the subject binding and the time the answer was committed, so it cannot
/// carry the answer itself. The provider judges the answer by that time, at
/// microsecond precision.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewAskAnswer {
    pub subject: SubjectBinding,
    pub answered_at: DateTime<Utc>,
}

impl ReviewAskAnswer {
    pub fn check(&self) -> Result<(), ProtocolError> {
        self.subject.check()?;
        if !self
            .answered_at
            .timestamp_subsec_nanos()
            .is_multiple_of(1_000)
        {
            return Err(ProtocolError::AskTimes);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(
    tag = "outcome",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ReviewCancelResponse<S = ReviewResultStatus> {
    Cancelled { result: ReviewResult<S> },
    AlreadyTerminal { result: ReviewResult<S> },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewCompletion {
    #[serde(rename = "type")]
    pub event_type: ReviewCompletionType,
    pub event_id: Uuid,
    pub request_id: Uuid,
    pub result_id: Uuid,
    pub completed_at: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ReviewCompletionType {
    #[serde(rename = "review.completed")]
    ReviewCompleted,
}

pub fn canonical_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, ProtocolError> {
    let value = serde_json::to_value(value).map_err(|_| ProtocolError::Canonical)?;
    check_json_complexity(&value)?;
    registry_platform_canonical_json::canonicalize_json(&value)
        .map_err(|_| ProtocolError::Canonical)
}

fn check_json_complexity(value: &Value) -> Result<(), ProtocolError> {
    let mut pending = vec![(value, 1usize)];
    let mut nodes = 0usize;
    while let Some((value, depth)) = pending.pop() {
        nodes = nodes.checked_add(1).ok_or(ProtocolError::JsonComplexity)?;
        if depth > MAXIMUM_JSON_DEPTH || nodes > MAXIMUM_JSON_NODES {
            return Err(ProtocolError::JsonComplexity);
        }
        match value {
            Value::Array(items) => pending.extend(items.iter().map(|item| (item, depth + 1))),
            Value::Object(fields) => {
                pending.extend(fields.values().map(|item| (item, depth + 1)));
            }
            Value::Number(number) => {
                let portable = if let Some(value) = number.as_i64() {
                    value.unsigned_abs() <= MAXIMUM_PORTABLE_JSON_INTEGER
                } else if let Some(value) = number.as_u64() {
                    value <= MAXIMUM_PORTABLE_JSON_INTEGER
                } else {
                    // `serde_json::Number` preserves whether a value was built as
                    // an integer or a floating-point number. The interop limit is
                    // for integer representations that JavaScript cannot carry
                    // exactly; finite scientific values remain valid JSON numbers.
                    number.as_f64().is_some()
                };
                if !portable {
                    return Err(ProtocolError::JsonIntegerRange);
                }
            }
            Value::Null | Value::Bool(_) | Value::String(_) => {}
        }
    }
    Ok(())
}

/// Checks the text a decision gives for release to the subject's owner.
pub fn check_public_reason(value: &str) -> Result<(), ProtocolError> {
    check_bounded_text(value, MAXIMUM_PUBLIC_REASON_BYTES).map_err(|_| ProtocolError::PublicReason)
}

fn check_bounded_text(value: &str, maximum: usize) -> Result<(), ProtocolError> {
    if value.trim().is_empty() || value.len() > maximum || value.chars().any(char::is_control) {
        Err(ProtocolError::Text)
    } else {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ProtocolError {
    #[error("the review deadline or terminal evidence does not match the timed submission")]
    Deadline,
    #[error("a policy pin requires both version and digest")]
    PolicySelection,
    #[error("digest must be a lowercase sha256 digest")]
    Digest,
    #[error("a review progress code must be a lowercase local identifier")]
    ProgressCode,
    #[error("a required text value is empty, unbounded, or contains controls")]
    Text,
    #[error("the review context exceeds the protocol bound")]
    ContextTooLarge,
    #[error("the submitted review context must be an object")]
    ContextShape,
    #[error("the create request exceeds the protocol bound")]
    CreateTooLarge,
    #[error("the result or result constraints exceed the protocol bound")]
    ResultTooLarge,
    #[error("the review result payload must be an object")]
    ResultShape,
    #[error("the value cannot be canonically encoded")]
    Canonical,
    #[error("the JSON value exceeds the protocol complexity bound")]
    JsonComplexity,
    #[error("a JSON integer is outside the portable exact-integer range")]
    JsonIntegerRange,
    #[error("the terminal status does not permit the supplied outcome or result")]
    TerminalPayload,
    #[error(
        "reviewer-facing text must be non-blank text of at most 2000 UTF-8 bytes without control characters"
    )]
    PublicReason,
    #[error("result availability must end after completion")]
    Availability,
    #[error("a correlation identifier cannot be the nil UUID")]
    Identifier,
    #[error("the result endpoint returned a status outside the review lookup contract")]
    UnexpectedResultStatus,
    #[error("an ask lists at most eight distinct wants")]
    AskWants,
    #[error("changed inputs are at most 256 distinct, bounded input names")]
    ChangedInputs,
    #[error("a compared submission digest requires the changed inputs")]
    ComparedSubmission,
    #[error(
        "work names a procedure and a step, each non-blank text of at most 128 UTF-8 bytes without control characters, and a round of 1 or more"
    )]
    Work,
    #[error(
        "ask times must be ordered, match the ask state and have at most microsecond precision"
    )]
    AskTimes,
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use serde_json::json;

    use super::*;

    fn request() -> ReviewCreateRequest {
        ReviewCreateRequest {
            policy: PolicyBinding {
                id: "registry-correction".to_owned(),
                version: "1".to_owned(),
                digest: ContentDigest::for_bytes(b"policy"),
            }
            .into(),
            subject: SubjectBinding {
                source: "registry".to_owned(),
                subject_type: "change-request".to_owned(),
                id: "proposal-7".to_owned(),
                version: "3".to_owned(),
                digest: ContentDigest::for_bytes(b"proposal"),
            },
            requester_reference: "source-request-7".to_owned(),
            title: None,
            first_submitted_at: None,
            initiator: Some(HumanIdentity {
                issuer: "https://issuer.example".to_owned(),
                principal_claim: "registry_principal".to_owned(),
                subject: "person-2".to_owned(),
            }),
            changed_inputs: None,
            compared_submission_digest: None,
            work: None,
            context: ReviewContext::CurrentSource {
                binding: SourceContextBinding {
                    reference: "proposal-7".to_owned(),
                },
            },
            result_constraints: None,
        }
    }

    #[test]
    fn formal_return_round_binds_one_exact_predecessor_and_keeps_v1_independent() {
        let mut request = request();
        request.first_submitted_at = Some(Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap());
        request.work = Some(ReviewWork {
            procedure: "filing".into(),
            step: "correct".into(),
            round: 2,
        });
        let mut prior = request.subject.clone();
        prior.version = "2".into();
        prior.digest = ContentDigest::for_bytes(b"earlier");
        let body = json!({"display":{}, "returnReview":{"version":1,"previous":{
            "requestId":Uuid::from_u128(10),"resultId":Uuid::from_u128(20),
            "submissionDigest":ContentDigest::for_bytes(b"returned"),"subject":prior
        }}});
        let digest = |snapshot: Value| {
            let mut request = request.clone();
            request.context = ReviewContext::Submitted { snapshot };
            work_submission_digest(
                "requester",
                "registry",
                &ReviewWorkSubmission {
                    request,
                    work_id: Uuid::from_u128(1),
                    expires_after_seconds: None,
                },
            )
        };
        let expected = digest(body.clone()).expect("a bound corrected filing has a review digest");
        assert!(digest(json!({})).is_err());
        assert!(digest(json!({"display":{},"returnReview":{"version":1}})).is_err());
        for (path, value) in [
            ("/returnReview/version", json!(2)),
            ("/returnReview/previous", Value::Null),
            ("/returnReview/previous/requestId", json!(Uuid::nil())),
            ("/returnReview/previous/resultId", json!(Uuid::nil())),
            ("/returnReview/previous/subject/id", json!("different")),
            ("/returnReview/previous/subject/version", json!("3")),
            ("/returnReview/previous/subject/version", json!("02")),
        ] {
            let mut changed = body.clone();
            *changed.pointer_mut(path).unwrap() = value;
            assert!(digest(changed).is_err(), "{path}");
        }
        let mut other = body;
        other["returnReview"]["previous"]["resultId"] = json!(Uuid::from_u128(21));
        assert_ne!(expected, digest(other).unwrap());
    }

    #[test]
    fn a_request_without_optional_members_keeps_its_submission_digest() {
        // Pinned before `changedInputs` existed: an absent optional member
        // must leave every retained submission digest unchanged.
        let mut bare = request();
        bare.initiator = None;
        assert_eq!(
            submission_digest("producer", "source", &bare)
                .unwrap()
                .as_str(),
            "sha256:0909614430d395c46a9595f1f358c62db96059cc60909fae368cfd6d10f7a8d6"
        );
    }

    #[test]
    fn changed_inputs_are_bounded_distinct_names_that_bind_the_submission() {
        let original = request();
        let body = serde_json::to_value(&original).unwrap();
        assert!(body.get("changedInputs").is_none());
        let before = submission_digest("producer", "source", &original).unwrap();

        let mut named = body.clone();
        named["changedInputs"] = json!(["place-of-birth", "child-name"]);
        let parsed: ReviewCreateRequest = serde_json::from_value(named.clone()).unwrap();
        parsed.check().unwrap();
        assert_eq!(serde_json::to_value(&parsed).unwrap(), named);
        assert_ne!(
            submission_digest("producer", "source", &parsed).unwrap(),
            before
        );

        // An empty list says nothing changed; it is not the same as absent.
        let mut empty = body.clone();
        empty["changedInputs"] = json!([]);
        let parsed: ReviewCreateRequest = serde_json::from_value(empty.clone()).unwrap();
        parsed.check().unwrap();
        assert_eq!(serde_json::to_value(&parsed).unwrap(), empty);
        assert_ne!(
            submission_digest("producer", "source", &parsed).unwrap(),
            before
        );

        // Names only: a value never travels in this member.
        for shaped in [
            json!([{"name": "child-name", "value": "Ana"}]),
            json!({"child-name": "Ana"}),
            Value::Null,
        ] {
            let mut input = body.clone();
            input["changedInputs"] = shaped;
            assert!(serde_json::from_value::<ReviewCreateRequest>(input).is_err());
        }
        let too_many = (0..=MAXIMUM_CHANGED_INPUTS)
            .map(|index| format!("input-{index}"))
            .collect::<Vec<_>>();
        for invalid in [
            vec![String::new()],
            vec!["x".repeat(MAXIMUM_IDENTIFIER_BYTES + 1)],
            vec!["child\nname".to_owned()],
            vec!["child-name".to_owned(), "child-name".to_owned()],
            too_many,
        ] {
            let mut request = original.clone();
            request.changed_inputs = Some(invalid);
            assert_eq!(request.check(), Err(ProtocolError::ChangedInputs));
        }
    }

    #[test]
    fn the_first_submission_time_is_optional_and_binds_the_submission() {
        let original = request();
        let body = serde_json::to_value(&original).unwrap();
        assert!(
            body.get("firstSubmittedAt").is_none(),
            "a request without the time keeps its digest"
        );
        let mut timed = body.clone();
        timed["firstSubmittedAt"] = json!("2026-01-05T08:00:00.123456Z");
        let parsed: ReviewCreateRequest = serde_json::from_value(timed.clone()).unwrap();
        parsed.check().unwrap();
        assert_eq!(serde_json::to_value(&parsed).unwrap(), timed);
        assert_ne!(
            submission_digest("producer", "source", &original).unwrap(),
            submission_digest("producer", "source", &parsed).unwrap()
        );
        for invalid in [json!("yesterday"), json!(""), json!(17)] {
            timed["firstSubmittedAt"] = invalid;
            assert!(serde_json::from_value::<ReviewCreateRequest>(timed.clone()).is_err());
        }
    }

    #[test]
    fn a_compared_submission_digest_binds_the_submission_and_needs_changed_inputs() {
        let mut named = request();
        named.changed_inputs = Some(vec!["child-name".to_owned()]);
        let body = serde_json::to_value(&named).unwrap();
        assert!(body.get("comparedSubmissionDigest").is_none());
        named
            .check()
            .expect("changed inputs without the digest stay valid");
        let digest = |request: &ReviewCreateRequest| {
            submission_digest("producer", "source", request).unwrap()
        };

        let mut compared = body.clone();
        compared["comparedSubmissionDigest"] = json!(digest(&request()));
        let parsed: ReviewCreateRequest = serde_json::from_value(compared.clone()).unwrap();
        assert_eq!(serde_json::to_value(&parsed).unwrap(), compared);
        let mut other = parsed.clone();
        other.compared_submission_digest = Some(ContentDigest::for_bytes(b"another submission"));
        assert_ne!(digest(&parsed), digest(&named));
        assert_ne!(digest(&parsed), digest(&other));

        let mut alone = parsed;
        alone.changed_inputs = None;
        assert_eq!(alone.check(), Err(ProtocolError::ComparedSubmission));
        assert_eq!(
            submission_digest("producer", "source", &alone),
            Err(ProtocolError::ComparedSubmission)
        );
        for invalid in [Value::Null, json!("3"), json!(["sha256:"])] {
            let mut input = body.clone();
            input["comparedSubmissionDigest"] = invalid;
            assert!(serde_json::from_value::<ReviewCreateRequest>(input).is_err());
        }
    }

    #[test]
    fn work_binds_the_submission_and_a_missing_round_is_the_first() {
        // Without `work` the digest is the one pinned in
        // `a_request_without_optional_members_keeps_its_submission_digest`.
        let mut bare = request();
        bare.initiator = None;
        let body = serde_json::to_value(&bare).unwrap();
        assert!(body.get("work").is_none());
        let digest = |body: &Value| {
            let request: ReviewCreateRequest = serde_json::from_value(body.clone()).unwrap();
            submission_digest("producer", "source", &request).unwrap()
        };
        let with = |work: Value| {
            let mut body = body.clone();
            body["work"] = work;
            body
        };

        let first = with(json!({"procedure":"small-event-permit","step":"check-place","round":1}));
        // Computed outside this crate from the canonical JSON of the request.
        assert_eq!(
            digest(&first).as_str(),
            "sha256:7840bc13dbe6f84d32a9e0c548e025c784965d38d15cb90bbd49ceab5069176a"
        );
        let unnumbered = with(json!({"procedure":"small-event-permit","step":"check-place"}));
        assert_eq!(digest(&unnumbered), digest(&first));
        let parsed: ReviewCreateRequest = serde_json::from_value(unnumbered).unwrap();
        assert_eq!(serde_json::to_value(&parsed).unwrap(), first);

        let distinct = [
            body.clone(),
            first,
            with(json!({"procedure":"small-event-permit","step":"check-place","round":2})),
            with(json!({"procedure":"small-event-permit","step":"check-date"})),
            with(json!({"procedure":"street-closure","step":"check-place"})),
            with(json!({"procedure":"check-place","step":"small-event-permit"})),
        ]
        .iter()
        .map(digest)
        .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(distinct.len(), 6);
    }

    #[test]
    fn work_names_a_bounded_procedure_step_and_round() {
        let work = |procedure: &str, step: &str, round: u32| {
            let mut request = request();
            request.work = Some(ReviewWork {
                procedure: procedure.to_owned(),
                step: step.to_owned(),
                round,
            });
            request
        };
        let longest = "x".repeat(MAXIMUM_IDENTIFIER_BYTES);
        work(&longest, &longest, u32::MAX).check().unwrap();

        let too_long = "x".repeat(MAXIMUM_IDENTIFIER_BYTES + 1);
        // The unit separator and a C1 control are named because a provider
        // may join identifiers with a control character.
        for invalid in [
            "",
            " ",
            too_long.as_str(),
            "check\u{1f}place",
            "check\nplace",
            "check\u{85}place",
        ] {
            for request in [
                work(invalid, "check-place", 1),
                work("small-event-permit", invalid, 1),
            ] {
                assert_eq!(request.check(), Err(ProtocolError::Work), "{invalid:?}");
                assert_eq!(
                    submission_digest("producer", "source", &request),
                    Err(ProtocolError::Work)
                );
            }
        }
        assert_eq!(
            work("small-event-permit", "check-place", 0).check(),
            Err(ProtocolError::Work)
        );

        let body = serde_json::to_value(request()).unwrap();
        for shaped in [
            Value::Null,
            json!("small-event-permit"),
            json!({}),
            json!({"procedure":"small-event-permit"}),
            json!({"step":"check-place"}),
            json!({"procedure":"small-event-permit","step":"check-place","round":null}),
            json!({"procedure":"small-event-permit","step":"check-place","round":"1"}),
            json!({"procedure":"small-event-permit","step":"check-place","round":-1}),
            json!({"procedure":"small-event-permit","step":"check-place","round":1.5}),
            json!({"procedure":"small-event-permit","step":"check-place","label":"Small event"}),
        ] {
            let mut input = body.clone();
            input["work"] = shaped.clone();
            assert!(
                serde_json::from_value::<ReviewCreateRequest>(input).is_err(),
                "{shaped}"
            );
        }
    }

    #[test]
    fn optional_review_title_is_bounded_and_binds_the_submission() {
        let original = request();
        let body = serde_json::to_value(&original).unwrap();
        assert!(body.get("title").is_none());
        let mut titled = body.clone();
        titled["title"] = Value::String("é".repeat(512));
        let parsed: ReviewCreateRequest = serde_json::from_value(titled.clone()).unwrap();
        assert_eq!(serde_json::to_value(&parsed).unwrap(), titled);
        assert_ne!(
            submission_digest("producer", "source", &original).unwrap(),
            submission_digest("producer", "source", &parsed).unwrap()
        );
        for invalid in [
            Value::Null,
            Value::Bool(true),
            Value::String(String::new()),
            Value::String("é".repeat(513)),
            Value::String("Allow\nreview".to_owned()),
        ] {
            let mut input = body.clone();
            input["title"] = invalid;
            assert!(serde_json::from_value::<ReviewCreateRequest>(input)
                .map_or(true, |request| request.check().is_err()));
        }
    }

    #[test]
    fn a_human_identity_requires_its_principal_claim_binding() {
        let mut value = serde_json::to_value(request()).unwrap();
        value["initiator"]
            .as_object_mut()
            .unwrap()
            .remove("principalClaim");
        let decoded: ReviewCreateRequest =
            serde_json::from_value(value).expect("retained pre-binding requests remain decodable");
        assert_eq!(decoded.check(), Err(ProtocolError::Text));
    }

    #[test]
    fn policy_selection_freezes_the_original_selector_in_submission_identity() {
        let strict = request();
        let binding = PolicyBinding {
            id: strict.policy.id.clone(),
            version: "1".into(),
            digest: ContentDigest::for_bytes(b"policy"),
        };
        let mut current = strict.clone();
        current.policy = PolicySelection::current(&binding.id);
        assert_eq!(
            serde_json::to_value(&current.policy).unwrap(),
            json!({"id": binding.id})
        );
        assert!(current.check().is_ok());
        assert!(current.policy.matches(&binding));
        assert_ne!(
            submission_digest("producer", "registry", &current).unwrap(),
            submission_digest("producer", "registry", &strict).unwrap()
        );
        let mut changed = binding.clone();
        changed.version = "2".into();
        changed.digest = ContentDigest::for_bytes(b"next policy");
        assert!(current.policy.matches(&changed));
        assert!(!strict.policy.matches(&changed));
        changed.id = "another-policy".into();
        assert!(!current.policy.matches(&changed));
        for partial in [
            json!({"id": "review", "version": "1"}),
            json!({"id": "review", "digest": binding.digest}),
        ] {
            let partial: PolicySelection = serde_json::from_value(partial).unwrap();
            assert_eq!(partial.check(), Err(ProtocolError::PolicySelection));
            assert!(!partial.matches(&binding));
        }
        for invalid in [
            json!({"id":"review","version":null}),
            json!({"id":"review","digest":null}),
            json!({"id":"review","pin":{}}),
        ] {
            assert!(serde_json::from_value::<PolicySelection>(invalid).is_err());
        }
    }

    #[test]
    fn progress_codes_follow_the_shared_local_identifier_grammar() {
        for accepted in [
            "a",
            "reviewing",
            "identity-check_2",
            &format!("a{}", "b".repeat(63)),
        ] {
            let code = ReviewProgressCode::parse(accepted).expect("valid progress code");
            assert_eq!(code.as_str(), accepted);
            assert_eq!(serde_json::to_value(&code).unwrap(), json!(accepted));
            assert_eq!(
                serde_json::from_value::<ReviewProgressCode>(json!(accepted)).unwrap(),
                code
            );
        }
        for refused in [
            "".to_owned(),
            "First".to_owned(),
            "1st".to_owned(),
            "_first".to_owned(),
            "first.review".to_owned(),
            "first review".to_owned(),
            format!("a{}", "b".repeat(64)),
        ] {
            assert_eq!(
                ReviewProgressCode::parse(&refused),
                Err(ProtocolError::ProgressCode),
                "{refused}"
            );
            assert!(serde_json::from_value::<ReviewProgressCode>(json!(refused)).is_err());
        }
    }

    #[test]
    fn request_view_omits_absent_progress_for_wire_compatibility() {
        let view = ReviewRequestView {
            request_id: Uuid::from_u128(7),
            subject: request().subject,
            policy: PolicyBinding {
                id: "registry-correction".to_owned(),
                version: "1".to_owned(),
                digest: ContentDigest::for_bytes(b"policy"),
            },
            submission_digest: ContentDigest::for_bytes(b"submission"),
            requester_reference: "proposal-7".to_owned(),
            lifecycle: ReviewRequestLifecycle::Reviewing,
            active_stage: Some("legal".to_owned()),
            progress_code: None,
            created_at: Utc.with_ymd_and_hms(2026, 9, 19, 0, 0, 0).unwrap(),
            updated_at: Utc.with_ymd_and_hms(2026, 9, 19, 0, 0, 1).unwrap(),
        };
        let value = serde_json::to_value(&view).unwrap();
        assert!(value.get("progressCode").is_none());
        assert_eq!(
            serde_json::from_value::<ReviewRequestView>(value).unwrap(),
            view
        );
    }

    #[test]
    fn expected_policy_is_required_and_changes_submission_identity() {
        let original = request();
        let value = serde_json::to_value(&original).unwrap();
        let mut missing = value.clone();
        missing.as_object_mut().unwrap().remove("policy");
        assert!(serde_json::from_value::<ReviewCreateRequest>(missing.clone()).is_err());
        missing["kind"] = json!(original.policy.id);
        assert!(serde_json::from_value::<ReviewCreateRequest>(missing).is_err());
        let mut unknown = value.clone();
        unknown["kind"] = json!(original.policy.id);
        assert!(serde_json::from_value::<ReviewCreateRequest>(unknown).is_err());
        let mut unknown_policy_field = value.clone();
        unknown_policy_field["policy"]["other"] = json!(true);
        assert!(serde_json::from_value::<ReviewCreateRequest>(unknown_policy_field).is_err());

        let digest = submission_digest("producer-a", "registry", &original).unwrap();
        for (field, changed) in [
            ("id", json!("other-policy")),
            ("version", json!("2")),
            ("digest", json!(ContentDigest::for_bytes(b"changed-policy"))),
        ] {
            let mut changed_value = value.clone();
            changed_value["policy"][field] = changed;
            let changed: ReviewCreateRequest = serde_json::from_value(changed_value).unwrap();
            assert_ne!(
                submission_digest("producer-a", "registry", &changed).unwrap(),
                digest,
                "submission digest must bind policy {field}"
            );
        }
    }

    #[test]
    fn create_request_validates_the_complete_policy_binding() {
        for field in ["id", "version"] {
            for invalid in [String::new(), "x".repeat(MAXIMUM_IDENTIFIER_BYTES + 1)] {
                let mut value = serde_json::to_value(request()).unwrap();
                value["policy"][field] = json!(invalid);
                let request: ReviewCreateRequest = serde_json::from_value(value).unwrap();
                assert!(request.check().is_err(), "invalid policy {field}");
            }
        }
        let mut value = serde_json::to_value(request()).unwrap();
        value["policy"]["digest"] = json!("not-a-digest");
        assert!(serde_json::from_value::<ReviewCreateRequest>(value).is_err());
    }

    #[test]
    fn submission_digest_binds_producer_namespace_and_entire_request() {
        let request = request();
        let digest = submission_digest("producer-a", "registry", &request).unwrap();
        assert_eq!(
            digest,
            submission_digest("producer-a", "registry", &request).unwrap()
        );
        assert_ne!(
            digest,
            submission_digest("producer-b", "registry", &request).unwrap()
        );
        let mut changed = request;
        changed.requester_reference = "other-reference".to_owned();
        assert_ne!(
            digest,
            submission_digest("producer-a", "registry", &changed).unwrap()
        );
    }

    #[test]
    fn result_constraints_must_be_objects() {
        for constraints in [json!("scalar"), json!(["array"])] {
            let mut request = request();
            request.result_constraints = Some(constraints);
            assert_eq!(request.check(), Err(ProtocolError::ResultShape));
        }
        let mut request = request();
        request.result_constraints = Some(json!({"type": "object"}));
        assert!(request.check().is_ok());
    }

    #[test]
    fn digest_bearing_json_requires_portable_exact_integers() {
        let mut request = request();
        request.context = ReviewContext::Submitted {
            snapshot: json!({"maximum": MAXIMUM_PORTABLE_JSON_INTEGER}),
        };
        assert!(request.check().is_ok());

        request.context = ReviewContext::Submitted {
            snapshot: json!({"tooLarge": MAXIMUM_PORTABLE_JSON_INTEGER + 1}),
        };
        assert_eq!(request.check(), Err(ProtocolError::JsonIntegerRange));

        request.context = ReviewContext::Submitted {
            snapshot: json!({"tooSmall": -(MAXIMUM_PORTABLE_JSON_INTEGER as i64) - 1}),
        };
        assert_eq!(request.check(), Err(ProtocolError::JsonIntegerRange));

        request.context = ReviewContext::Submitted {
            snapshot: json!({"scientific": 1e100_f64}),
        };
        assert!(request.check().is_ok());
    }

    #[test]
    fn create_request_preserves_explicit_null_result_constraints() {
        let mut value = serde_json::to_value(request()).expect("serialize review create request");
        value["resultConstraints"] = Value::Null;
        let explicit_null: ReviewCreateRequest =
            serde_json::from_value(value).expect("deserialize explicit null result constraints");
        assert_eq!(explicit_null.result_constraints, Some(Value::Null));

        let omitted: ReviewCreateRequest = serde_json::from_value(json!({
            "policy": {
                "id": "registry-correction",
                "version": "1",
                "digest": ContentDigest::for_bytes(b"policy").to_string()
            },
            "subject": {
                "source": "registry",
                "type": "change-request",
                "id": "proposal-7",
                "version": "3",
                "digest": ContentDigest::for_bytes(b"proposal").to_string()
            },
            "requesterReference": "source-request-7",
            "context": {
                "mode": "current-source",
                "binding": {"reference": "proposal-7"}
            }
        }))
        .expect("deserialize omitted result constraints");
        assert_eq!(omitted.result_constraints, None);
    }

    fn decided_result(status: ReviewResultStatus, outcome: Option<&str>) -> ReviewResult {
        let completed_at = Utc.with_ymd_and_hms(2026, 9, 19, 0, 0, 0).unwrap();
        ReviewResult {
            result_id: Uuid::from_u128(0x1),
            request_id: Uuid::nil(),
            subject: request().subject,
            policy: PolicyBinding {
                id: "registry-correction".to_owned(),
                version: "1".to_owned(),
                digest: ContentDigest::for_bytes(b"policy"),
            },
            submission_digest: ContentDigest::for_bytes(b"submission"),
            status,
            outcome: outcome.map(str::to_owned),
            public_reason: None,
            result: None,
            completed_at,
            available_until: completed_at + chrono::Duration::days(30),
        }
    }

    #[test]
    fn approved_result_names_its_outcome_but_carries_no_payload() {
        let mut result = decided_result(ReviewResultStatus::Approved, Some("approved"));
        assert!(result.check().is_ok());
        result.result = Some(json!({"approved": true}));
        assert_eq!(result.check(), Err(ProtocolError::TerminalPayload));
    }

    #[test]
    fn only_a_pinned_approval_form_accepts_a_structured_result() {
        let mut result = decided_result(ReviewResultStatus::Approved, Some("granted"));
        result.result = Some(json!({"amount":1500,"expires":"2028-07-14"}));
        let pin = result.policy.clone();
        let mut other = pin.clone();
        other.digest = ContentDigest::for_bytes(b"other form");
        assert!(result.check().is_err());
        assert!(result.check_with_approval_form(Some(&other)).is_err());
        result.check_with_approval_form(Some(&pin)).unwrap();
        result.result = Some(json!(["wrong"]));
        assert!(result.check_with_approval_form(Some(&pin)).is_err());
        result.result = Some(json!({"secret":"x".repeat(MAXIMUM_RESULT_BYTES)}));
        assert!(result.check_with_approval_form(Some(&pin)).is_err());
        result.result = Some(json!({"amount":1500}));
        result.status = ReviewResultStatus::Cancelled;
        assert!(result.check_with_approval_form(Some(&pin)).is_err());
    }

    #[test]
    fn every_decided_result_requires_an_outcome() {
        for status in [
            ReviewResultStatus::Approved,
            ReviewResultStatus::Rejected,
            ReviewResultStatus::ChangesRequested,
            ReviewResultStatus::Answered,
        ] {
            assert_eq!(
                decided_result(status, None).check(),
                Err(ProtocolError::TerminalPayload),
                "{status:?}"
            );
            assert!(decided_result(status, Some("outcome")).check().is_ok());
        }
    }

    #[test]
    fn closed_results_carry_no_outcome_or_public_reason() {
        for status in [
            ReviewResultStatus::Cancelled,
            ReviewResultStatus::Superseded,
        ] {
            assert!(decided_result(status, None).check().is_ok());
            assert_eq!(
                decided_result(status, Some("approved")).check(),
                Err(ProtocolError::TerminalPayload)
            );
            let mut result = decided_result(status, None);
            result.public_reason = Some("Closed by the producer.".to_owned());
            assert_eq!(result.check(), Err(ProtocolError::TerminalPayload));
        }
    }

    #[test]
    fn decided_results_carry_a_bounded_public_reason() {
        let mut result = decided_result(ReviewResultStatus::Rejected, Some("rejected"));
        result.public_reason = Some("The submitted address could not be verified.".to_owned());
        assert!(result.check().is_ok());
        assert_eq!(
            serde_json::to_value(&result).unwrap()["publicReason"],
            json!("The submitted address could not be verified.")
        );
        result.public_reason = Some("x".repeat(MAXIMUM_PUBLIC_REASON_BYTES));
        assert!(result.check().is_ok());
        for refused in [
            "x".repeat(MAXIMUM_PUBLIC_REASON_BYTES + 1),
            "   ".to_owned(),
            "line\u{0}break".to_owned(),
        ] {
            result.public_reason = Some(refused);
            assert_eq!(result.check(), Err(ProtocolError::PublicReason));
        }
        assert!(ProtocolError::PublicReason
            .to_string()
            .contains(&MAXIMUM_PUBLIC_REASON_BYTES.to_string()));
        result.public_reason = None;
        assert!(serde_json::to_value(&result)
            .unwrap()
            .get("publicReason")
            .is_none());
    }

    #[test]
    fn corrective_results_require_a_configured_outcome() {
        let completed_at = Utc.with_ymd_and_hms(2026, 9, 19, 0, 0, 0).unwrap();
        let result = ReviewResult {
            result_id: Uuid::from_u128(0x1),
            request_id: Uuid::nil(),
            subject: request().subject,
            policy: PolicyBinding {
                id: "registry-correction".to_owned(),
                version: "1".to_owned(),
                digest: ContentDigest::for_bytes(b"policy"),
            },
            submission_digest: ContentDigest::for_bytes(b"submission"),
            status: ReviewResultStatus::ChangesRequested,
            outcome: None,
            public_reason: None,
            result: None,
            completed_at,
            available_until: completed_at + chrono::Duration::days(30),
        };
        assert_eq!(result.check(), Err(ProtocolError::TerminalPayload));
    }

    #[test]
    fn a_nil_result_identifier_cannot_anchor_stored_results() {
        let completed_at = Utc.with_ymd_and_hms(2026, 9, 19, 0, 0, 0).unwrap();
        let mut result = ReviewResult {
            result_id: Uuid::from_u128(0x1),
            request_id: Uuid::nil(),
            subject: request().subject,
            policy: PolicyBinding {
                id: "registry-correction".to_owned(),
                version: "1".to_owned(),
                digest: ContentDigest::for_bytes(b"policy"),
            },
            submission_digest: ContentDigest::for_bytes(b"submission"),
            status: ReviewResultStatus::Approved,
            outcome: Some("approved".to_owned()),
            public_reason: None,
            result: None,
            completed_at,
            available_until: completed_at + chrono::Duration::days(30),
        };
        assert!(result.check().is_ok());
        result.result_id = Uuid::nil();
        assert_eq!(result.check(), Err(ProtocolError::Identifier));
    }

    #[test]
    fn corrective_result_payloads_must_be_objects() {
        let completed_at = Utc.with_ymd_and_hms(2026, 9, 19, 0, 0, 0).unwrap();
        for payload in [json!("scalar"), json!(["array"])] {
            let result = ReviewResult {
                result_id: Uuid::from_u128(0x1),
                request_id: Uuid::nil(),
                subject: request().subject,
                policy: PolicyBinding {
                    id: "registry-correction".to_owned(),
                    version: "1".to_owned(),
                    digest: ContentDigest::for_bytes(b"policy"),
                },
                submission_digest: ContentDigest::for_bytes(b"submission"),
                status: ReviewResultStatus::ChangesRequested,
                outcome: Some("needs-correction".to_owned()),
                public_reason: None,
                result: Some(payload),
                completed_at,
                available_until: completed_at + chrono::Duration::days(30),
            };
            assert_eq!(result.check(), Err(ProtocolError::ResultShape));
        }
    }

    #[test]
    fn completion_envelope_contains_no_result_or_destination() {
        let completed_at = Utc.with_ymd_and_hms(2026, 9, 19, 0, 0, 0).unwrap();
        let completion = ReviewCompletion {
            event_type: ReviewCompletionType::ReviewCompleted,
            event_id: Uuid::nil(),
            request_id: Uuid::nil(),
            result_id: Uuid::nil(),
            completed_at,
        };
        assert_eq!(
            serde_json::to_value(completion).unwrap(),
            json!({
                "type": "review.completed",
                "eventId": Uuid::nil(),
                "requestId": Uuid::nil(),
                "resultId": Uuid::nil(),
                "completedAt": completed_at,
            })
        );
    }

    #[test]
    fn multi_word_protocol_values_are_kebab_case() {
        assert_eq!(
            serde_json::to_value(ReviewRequestLifecycle::ChangesRequested).unwrap(),
            json!("changes-requested")
        );
        assert_eq!(
            serde_json::to_value(ReviewResultStatus::ChangesRequested).unwrap(),
            json!("changes-requested")
        );
        assert!(
            serde_json::from_value::<ReviewRequestLifecycle>(json!("changes_requested")).is_err()
        );
        assert!(serde_json::from_value::<ReviewResultStatus>(json!("changes_requested")).is_err());

        let result = ReviewResult {
            result_id: Uuid::from_u128(1),
            request_id: Uuid::nil(),
            subject: request().subject,
            policy: PolicyBinding {
                id: "registry-correction".to_owned(),
                version: "1".to_owned(),
                digest: ContentDigest::for_bytes(b"policy"),
            },
            submission_digest: submission_digest("producer", "registry", &request()).unwrap(),
            status: ReviewResultStatus::Cancelled,
            outcome: None,
            public_reason: None,
            result: None,
            completed_at: Utc.with_ymd_and_hms(2026, 9, 19, 0, 0, 0).unwrap(),
            available_until: Utc.with_ymd_and_hms(2026, 9, 20, 0, 0, 0).unwrap(),
        };
        let already_terminal = serde_json::to_value(ReviewCancelResponse::AlreadyTerminal {
            result: result.clone(),
        })
        .unwrap();
        assert_eq!(already_terminal["outcome"], json!("already-terminal"));
        let mut previous_spelling = already_terminal;
        previous_spelling["outcome"] = json!("already_terminal");
        assert!(serde_json::from_value::<ReviewCancelResponse>(previous_spelling).is_err());
        assert_eq!(
            serde_json::to_value(ReviewCancelResponse::Cancelled { result }).unwrap()["outcome"],
            json!("cancelled")
        );
    }

    #[test]
    fn result_lookup_statuses_are_closed() {
        assert_eq!(
            ReviewResultLookup::from_status(202),
            Ok(ReviewResultLookup::Pending)
        );
        assert_eq!(
            ReviewResultLookup::from_status(500),
            Err(ProtocolError::UnexpectedResultStatus)
        );
    }

    #[test]
    fn constructed_json_values_are_depth_and_node_bounded() {
        let mut too_deep = Value::Null;
        for _ in 0..MAXIMUM_JSON_DEPTH {
            too_deep = json!([too_deep]);
        }
        assert_eq!(
            canonical_bytes(&too_deep),
            Err(ProtocolError::JsonComplexity)
        );

        let too_many_nodes = Value::Array(vec![Value::Null; MAXIMUM_JSON_NODES]);
        assert_eq!(
            canonical_bytes(&too_many_nodes),
            Err(ProtocolError::JsonComplexity)
        );
    }

    #[test]
    fn submitted_context_is_an_object() {
        for snapshot in [Value::Null, json!([]), json!("scalar")] {
            assert_eq!(
                ReviewContext::Submitted { snapshot }.check(),
                Err(ProtocolError::ContextShape)
            );
        }
        assert!(ReviewContext::Submitted {
            snapshot: json!({"field": "value"})
        }
        .check()
        .is_ok());
    }

    #[cfg(feature = "schema")]
    #[test]
    fn schemas_follow_the_wire_shape() {
        let digest = serde_json::to_value(schemars::schema_for!(ContentDigest)).unwrap();
        assert_eq!(digest["type"], "string");
        assert_eq!(digest["pattern"], "^sha256:[0-9a-f]{64}$");

        let create = serde_json::to_value(schemars::schema_for!(ReviewCreateRequest)).unwrap();
        assert_eq!(create["additionalProperties"], false);
        let required = create["required"].as_array().unwrap();
        for field in ["policy", "subject", "requesterReference", "context"] {
            assert!(required.contains(&json!(field)), "{field} is not required");
        }
        assert!(!required.contains(&json!("initiator")));
        assert!(!required.contains(&json!("resultConstraints")));
        assert!(!required.contains(&json!("work")));
        let work = &create["$defs"]["ReviewWork"];
        assert_eq!(work["additionalProperties"], false);
        assert_eq!(work["required"], json!(["procedure", "step"]));
        assert_eq!(work["properties"]["round"]["minimum"], 1);
        assert_eq!(work["properties"]["round"]["default"], 1);

        let result = serde_json::to_value(schemars::schema_for!(ReviewResult)).unwrap();
        let status = &result["$defs"]["ReviewResultStatus"];
        assert_eq!(
            status["enum"],
            json!([
                "approved",
                "rejected",
                "changes-requested",
                "answered",
                "cancelled",
                "superseded"
            ])
        );

        let cancel = serde_json::to_value(schemars::schema_for!(ReviewCancelResponse)).unwrap();
        let outcomes: Vec<_> = cancel["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .map(|branch| branch["properties"]["outcome"]["const"].clone())
            .collect();
        assert_eq!(outcomes, [json!("cancelled"), json!("already-terminal")]);
    }
}

#[cfg(test)]
mod policy_binding_tests {
    use super::*;
    #[test]
    fn expected_policy_is_required_and_old_kind_or_strategy_wire_is_refused() {
        let value = serde_json::json!({"policy":{"id":"review","version":"1","digest":ContentDigest::for_bytes(b"policy")},"subject":{"source":"source","type":"subject","id":"1","version":"1","digest":ContentDigest::for_bytes(b"subject")},"requesterReference":"request","context":{"mode":"submitted","snapshot":{}}});
        let request: ReviewCreateRequest = serde_json::from_value(value.clone()).unwrap();
        request.check().unwrap();
        let mut retired = value.clone();
        retired.as_object_mut().unwrap().remove("policy");
        retired["kind"] = serde_json::json!("review");
        assert!(serde_json::from_value::<ReviewCreateRequest>(retired).is_err());
        let mut retired = value;
        retired["context"] = serde_json::json!({"strategy":"submitted","snapshot":{}});
        assert!(serde_json::from_value::<ReviewCreateRequest>(retired).is_err());
        let original = submission_digest("producer", "source", &request).unwrap();
        let mut changed = request;
        changed.policy.version = Some("2".into());
        assert_ne!(
            original,
            submission_digest("producer", "source", &changed).unwrap()
        );
    }
}

#[cfg(test)]
mod ask_tests {
    use chrono::TimeZone;
    use serde_json::json;

    use super::*;

    fn at(hour: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 11, 27, hour, 0, 0).unwrap()
    }

    fn subject() -> SubjectBinding {
        SubjectBinding {
            source: "registry".to_owned(),
            subject_type: "change-request".to_owned(),
            id: "proposal-7".to_owned(),
            version: "3".to_owned(),
            digest: ContentDigest::for_bytes(b"proposal"),
        }
    }

    fn open_ask() -> ReviewAsk {
        ReviewAsk {
            ask_id: Uuid::from_u128(2),
            request_id: Uuid::from_u128(1),
            subject: subject(),
            text: "Please send the signed form.".to_owned(),
            wants: vec![ReviewAskWant::Answer {}, ReviewAskWant::Document {}],
            asked_at: at(1),
            due_at: Some(at(2)),
            state: ReviewAskState::Open,
            answered_at: None,
            closed_at: None,
        }
    }

    #[test]
    fn an_open_ask_is_accepted() {
        assert_eq!(open_ask().check(), Ok(()));
        let mut bare = open_ask();
        bare.wants.clear();
        bare.due_at = None;
        assert_eq!(bare.check(), Ok(()));
    }

    #[test]
    fn nil_identifiers_are_refused() {
        let mut ask = open_ask();
        ask.ask_id = Uuid::nil();
        assert_eq!(ask.check(), Err(ProtocolError::Identifier));
        let mut ask = open_ask();
        ask.request_id = Uuid::nil();
        assert_eq!(ask.check(), Err(ProtocolError::Identifier));
    }

    #[test]
    fn the_subject_binding_is_checked() {
        let mut ask = open_ask();
        ask.subject.id = " ".to_owned();
        assert_eq!(ask.check(), Err(ProtocolError::Text));
    }

    #[test]
    fn text_is_bounded_like_a_public_reason() {
        for bad in [
            String::new(),
            "  ".to_owned(),
            "a\nb".to_owned(),
            "x".repeat(MAXIMUM_PUBLIC_REASON_BYTES + 1),
        ] {
            let mut ask = open_ask();
            ask.text = bad;
            assert_eq!(ask.check(), Err(ProtocolError::PublicReason));
        }
        let mut ask = open_ask();
        ask.text = "x".repeat(MAXIMUM_PUBLIC_REASON_BYTES);
        assert_eq!(ask.check(), Ok(()));
    }

    #[test]
    fn wants_are_at_most_eight_and_distinct() {
        let mut ask = open_ask();
        ask.wants = vec![ReviewAskWant::Answer {}, ReviewAskWant::Answer {}];
        assert_eq!(ask.check(), Err(ProtocolError::AskWants));
        // Eight entries pass the count, so only the duplicate rule refuses them.
        ask.wants = vec![ReviewAskWant::Answer {}; MAXIMUM_ASK_WANTS];
        assert_eq!(ask.check(), Err(ProtocolError::AskWants));
        ask.wants = vec![ReviewAskWant::Answer {}; MAXIMUM_ASK_WANTS + 1];
        assert_eq!(ask.check(), Err(ProtocolError::AskWants));
        ask.wants = vec![ReviewAskWant::Document {}];
        assert_eq!(ask.check(), Ok(()));
    }

    #[test]
    fn the_due_time_follows_the_ask_time() {
        let mut ask = open_ask();
        ask.due_at = Some(ask.asked_at);
        assert_eq!(ask.check(), Err(ProtocolError::AskTimes));
        ask.due_at = Some(at(0));
        assert_eq!(ask.check(), Err(ProtocolError::AskTimes));
    }

    #[test]
    fn answered_at_is_present_exactly_when_answered() {
        let mut ask = open_ask();
        ask.state = ReviewAskState::Answered;
        assert_eq!(ask.check(), Err(ProtocolError::AskTimes));
        ask.answered_at = Some(at(2));
        assert_eq!(ask.check(), Ok(()));
        for state in [
            ReviewAskState::Open,
            ReviewAskState::Expired,
            ReviewAskState::Closed,
        ] {
            let mut other = open_ask();
            other.state = state;
            other.answered_at = Some(at(2));
            other.closed_at =
                matches!(state, ReviewAskState::Expired | ReviewAskState::Closed).then(|| at(3));
            assert_eq!(other.check(), Err(ProtocolError::AskTimes), "{state:?}");
        }
    }

    #[test]
    fn closed_at_is_present_exactly_when_expired_or_closed() {
        for state in [ReviewAskState::Expired, ReviewAskState::Closed] {
            let mut ask = open_ask();
            ask.state = state;
            assert_eq!(ask.check(), Err(ProtocolError::AskTimes), "{state:?}");
            ask.closed_at = Some(at(3));
            assert_eq!(ask.check(), Ok(()), "{state:?}");
        }
        for state in [ReviewAskState::Open, ReviewAskState::Answered] {
            let mut ask = open_ask();
            ask.state = state;
            ask.answered_at = (state == ReviewAskState::Answered).then(|| at(2));
            ask.closed_at = Some(at(3));
            assert_eq!(ask.check(), Err(ProtocolError::AskTimes), "{state:?}");
        }
    }

    #[test]
    fn ask_times_are_ordered() {
        // Answered before it was asked.
        let mut ask = open_ask();
        ask.state = ReviewAskState::Answered;
        ask.answered_at = Some(at(0));
        assert_eq!(ask.check(), Err(ProtocolError::AskTimes));
        ask.answered_at = Some(ask.asked_at);
        assert_eq!(ask.check(), Ok(()));
        // Closed or expired before it was asked.
        for state in [ReviewAskState::Expired, ReviewAskState::Closed] {
            let mut ask = open_ask();
            ask.state = state;
            ask.closed_at = Some(at(0));
            assert_eq!(ask.check(), Err(ProtocolError::AskTimes), "{state:?}");
        }
    }

    #[test]
    fn an_expired_ask_has_a_due_time_that_has_passed() {
        let mut ask = open_ask();
        ask.state = ReviewAskState::Expired;
        ask.due_at = None;
        ask.closed_at = Some(at(3));
        assert_eq!(ask.check(), Err(ProtocolError::AskTimes));
        ask.due_at = Some(at(4));
        assert_eq!(ask.check(), Err(ProtocolError::AskTimes));
        ask.due_at = Some(at(3));
        assert_eq!(ask.check(), Ok(()));
        // A closed ask may close before its due time.
        ask.state = ReviewAskState::Closed;
        ask.due_at = Some(at(4));
        assert_eq!(ask.check(), Ok(()));
    }

    #[test]
    fn the_answer_time_has_at_most_microsecond_precision() {
        let mut answer = ReviewAskAnswer {
            subject: subject(),
            answered_at: at(2) + chrono::Duration::microseconds(123_456),
        };
        assert_eq!(answer.check(), Ok(()));
        answer.answered_at += chrono::Duration::nanoseconds(1);
        assert_eq!(answer.check(), Err(ProtocolError::AskTimes));
    }

    #[test]
    fn the_not_open_problem_code_is_fixed() {
        assert_eq!(REVIEW_ASK_NOT_OPEN_PROBLEM, "review.ask-not-open");
    }

    #[test]
    fn wire_names_are_fixed() {
        let mut ask = open_ask();
        ask.state = ReviewAskState::Answered;
        ask.answered_at = Some(at(2));
        let value = serde_json::to_value(&ask).unwrap();
        assert_eq!(value["state"], json!("answered"));
        assert_eq!(
            value["wants"],
            json!([{"kind": "answer"}, {"kind": "document"}])
        );
        for member in [
            "askId",
            "requestId",
            "subject",
            "text",
            "askedAt",
            "dueAt",
            "answeredAt",
        ] {
            assert!(value.get(member).is_some(), "{member}");
        }
        assert!(value.get("closedAt").is_none());
        assert_eq!(
            serde_json::from_value::<ReviewAsk>(value.clone()).unwrap(),
            ask
        );

        for (state, word) in [
            (ReviewAskState::Open, "open"),
            (ReviewAskState::Answered, "answered"),
            (ReviewAskState::Expired, "expired"),
            (ReviewAskState::Closed, "closed"),
        ] {
            assert_eq!(serde_json::to_value(state).unwrap(), json!(word));
        }
        let mut unknown = value;
        unknown["extra"] = json!(true);
        assert!(serde_json::from_value::<ReviewAsk>(unknown).is_err());
        assert!(serde_json::from_value::<ReviewAskWant>(json!({"kind": "photo"})).is_err());
        assert!(
            serde_json::from_value::<ReviewAskWant>(json!({"kind": "answer", "x": 1})).is_err()
        );
    }

    #[test]
    fn the_answer_body_cannot_carry_text_or_anything_else() {
        let ok = json!({"subject": serde_json::to_value(subject()).unwrap(), "answeredAt": "2026-11-27T02:00:00Z"});
        let answer: ReviewAskAnswer = serde_json::from_value(ok.clone()).unwrap();
        assert_eq!(answer.answered_at, at(2));
        assert_eq!(answer.check(), Ok(()));
        for member in ["text", "files", "anything"] {
            let mut body = ok.clone();
            body[member] = json!("x");
            assert!(
                serde_json::from_value::<ReviewAskAnswer>(body).is_err(),
                "{member}"
            );
        }
        let mut bad = answer;
        bad.subject.version = String::new();
        assert_eq!(bad.check(), Err(ProtocolError::Text));
    }

    #[test]
    fn the_feed_is_shaped_like_the_result_feed() {
        let page = json!({
            "items": [{
                "eventId": Uuid::from_u128(9),
                "requestId": Uuid::from_u128(1),
                "askId": Uuid::from_u128(2),
                "changedAt": "2026-11-27T01:00:00Z"
            }],
            "nextCursor": Uuid::from_u128(9)
        });
        let parsed: ReviewAskFeedPage = serde_json::from_value(page.clone()).unwrap();
        assert_eq!(parsed.items[0].changed_at, at(1));
        assert_eq!(serde_json::to_value(&parsed).unwrap(), page);
        let mut extra = page;
        extra["items"][0]["text"] = json!("leak");
        assert!(serde_json::from_value::<ReviewAskFeedPage>(extra).is_err());
    }

    #[test]
    fn paths_follow_the_review_routes() {
        let request = Uuid::from_u128(1);
        let ask = Uuid::from_u128(2);
        assert_eq!(REVIEW_ASKS_FEED_PATH, "/v1/review-asks");
        assert_eq!(
            review_ask_path(request, ask),
            format!("/v1/review-requests/{request}/asks/{ask}")
        );
        assert_eq!(
            review_ask_answer_path(request, ask),
            format!("/v1/review-requests/{request}/asks/{ask}/answer")
        );
    }

    #[cfg(feature = "schema")]
    #[test]
    fn schemas_follow_the_wire_shape() {
        let ask = serde_json::to_value(schemars::schema_for!(ReviewAsk)).unwrap();
        assert_eq!(ask["additionalProperties"], false);
        assert_eq!(
            ask["$defs"]["ReviewAskState"]["enum"],
            json!(["open", "answered", "expired", "closed"])
        );
        assert_eq!(ask["properties"]["wants"]["maxItems"], 8);
        assert_eq!(ask["properties"]["wants"]["uniqueItems"], true);
        let answer = serde_json::to_value(schemars::schema_for!(ReviewAskAnswer)).unwrap();
        assert_eq!(answer["additionalProperties"], false);
        assert_eq!(answer["properties"].as_object().unwrap().len(), 2);
    }
}

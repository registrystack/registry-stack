use registry_platform_httpsec::TraceId;
use serde::{Deserialize, Serialize};
use std::fmt;

/// The probe answer. Members other than `status` are ignored so the client
/// keeps working against servers that report more.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct BRegProbeStatus {
    pub status: String,
}

/// A BReg artifact or protocol document with a caller-selected representation.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BRegRawDocument {
    media_type: String,
    bytes: Vec<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    representation_digest: Option<BRegRepresentationDigest>,
}

impl BRegRawDocument {
    pub(crate) fn new(media_type: String, bytes: Vec<u8>) -> Self {
        Self {
            media_type,
            bytes,
            representation_digest: None,
        }
    }

    pub(crate) fn with_representation_digest(
        media_type: String,
        bytes: Vec<u8>,
        representation_digest: Option<BRegRepresentationDigest>,
    ) -> Self {
        Self {
            media_type,
            bytes,
            representation_digest,
        }
    }

    pub(crate) fn with_verified_digest(self, digest: BRegRepresentationDigest) -> Self {
        Self {
            representation_digest: Some(digest),
            ..self
        }
    }

    #[must_use]
    pub fn media_type(&self) -> &str {
        &self.media_type
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The verified RFC 9530 `Repr-Digest` value for these exact bytes.
    #[must_use]
    pub fn representation_digest(&self) -> Option<&BRegRepresentationDigest> {
        self.representation_digest.as_ref()
    }
}

impl fmt::Debug for BRegRawDocument {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BRegRawDocument")
            .field("media_type", &self.media_type)
            .field("body_bytes", &self.bytes.len())
            .field(
                "representation_digest",
                &self.representation_digest.is_some(),
            )
            .finish_non_exhaustive()
    }
}

/// One strictly parsed RFC 9530 SHA-256 representation digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct BRegRepresentationDigest(String);

impl BRegRepresentationDigest {
    pub(crate) fn new(value: String) -> Self {
        Self(value)
    }

    /// Borrow the canonical `sha-256=:...:` field value.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A validated strong Base Registry Engine entity tag.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct BRegEtag(String);

impl BRegEtag {
    pub fn parse(value: &str) -> Result<Self, BRegEtagError> {
        let bytes = value.as_bytes();
        if bytes.len() < 8
            || bytes.len() > 256
            || !value.starts_with("\"breg-")
            || !value.ends_with('"')
            || !bytes[1..bytes.len() - 1]
                .iter()
                .all(|byte| matches!(byte, 0x21 | 0x23..=0x7e))
        {
            return Err(BRegEtagError);
        }
        Ok(Self(value.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for BRegEtag {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BRegEtag(<redacted>)")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("entity tag is not a strong Base Registry Engine tag")]
pub struct BRegEtagError;

#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BRegResponseMetadata {
    trace_id: TraceId,
    #[serde(skip_serializing_if = "Option::is_none")]
    etag: Option<BRegEtag>,
    #[serde(skip_serializing_if = "Option::is_none")]
    location: Option<String>,
    /// Kept for Rust callers that pin a peer release; language bindings do
    /// not carry response headers.
    #[serde(skip)]
    engine_version: Option<String>,
    #[serde(skip)]
    action_settlement: bool,
    #[serde(skip)]
    proposal_settlement: bool,
    #[serde(skip)]
    proposal_observation: bool,
    #[serde(skip)]
    response_bytes: Option<usize>,
}

impl BRegResponseMetadata {
    pub(crate) fn new(trace_id: TraceId, etag: Option<BRegEtag>) -> Self {
        Self {
            trace_id,
            etag,
            location: None,
            engine_version: None,
            action_settlement: false,
            proposal_settlement: false,
            proposal_observation: false,
            response_bytes: None,
        }
    }

    /// A Registry metadata response explicitly advertised by-key settlement
    /// for immediate Actions that support receipt lookup. The caller must
    /// separately check the selected action and its grants.
    #[must_use]
    pub fn supports_action_settlement(&self) -> bool {
        self.action_settlement
    }

    /// Check the selected Action and caller-visible operations separately.
    #[must_use]
    pub fn supports_proposal_settlement(&self) -> bool {
        self.proposal_settlement
    }

    /// Check the selected Proposal's Get grant separately.
    #[must_use]
    pub fn supports_proposal_observation(&self) -> bool {
        self.proposal_observation
    }

    pub(crate) fn with_action_settlement(mut self, headers: &reqwest::header::HeaderMap) -> Self {
        let unique = |name: &str, expected: &str| {
            let mut values = headers.get_all(name).iter();
            values.next().is_some_and(|h| h == expected) && values.next().is_none()
        };
        self.proposal_settlement = unique("registry-proposal-settlement", "by-key-v1");
        self.proposal_observation = unique("registry-proposal-status", "submission-v1");
        self.action_settlement = unique("registry-action-settlement", "by-key-v1");
        self
    }

    /// Exact decoded body size for bounded register and Proposal reads.
    /// No response bytes or cursor are exposed through this measure.
    #[must_use]
    pub fn response_bytes(&self) -> Option<usize> {
        self.response_bytes
    }

    pub(crate) fn with_response_bytes(mut self, size: usize) -> Self {
        self.response_bytes = Some(size);
        self
    }

    pub(crate) fn with_engine_version(mut self, engine_version: Option<String>) -> Self {
        self.engine_version = engine_version;
        self
    }

    pub(crate) fn with_location(mut self, location: String) -> Self {
        self.location = Some(location);
        self
    }

    #[must_use]
    pub fn trace_id(&self) -> &TraceId {
        &self.trace_id
    }

    #[must_use]
    pub fn etag(&self) -> Option<&BRegEtag> {
        self.etag.as_ref()
    }

    /// Root-relative, inert location returned by a successful create.
    ///
    /// The client validates this value but never follows or resolves it.
    #[must_use]
    pub fn location(&self) -> Option<&str> {
        self.location.as_deref()
    }

    /// The engine release the service reported in its
    /// `Registry-Engine-Version` response header, when that header was present
    /// and well formed. It describes the peer; it grants nothing.
    #[must_use]
    pub fn engine_version(&self) -> Option<&str> {
        self.engine_version.as_deref()
    }
}

impl fmt::Debug for BRegResponseMetadata {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BRegResponseMetadata")
            .field("trace_id", &self.trace_id)
            .field("etag", &self.etag.is_some())
            .field("location", &self.location.is_some())
            .field("engine_version", &self.engine_version)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BRegComplete<T> {
    pub value: T,
    pub metadata: BRegResponseMetadata,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BRegPage<T> {
    pub value: T,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continuation: Option<crate::BRegContinuation>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breg_etags_use_the_closed_strong_breg_grammar() {
        for valid in ["\"breg-a\"", "\"breg-record-v1-abcdef012345\""] {
            assert_eq!(BRegEtag::parse(valid).unwrap().as_str(), valid);
        }
        for invalid in [
            "W/\"breg-a\"",
            "\"relay\"",
            "\"breg-\"",
            "\"breg-has space\"",
            "\"breg-has\\\"quote\"",
        ] {
            assert!(BRegEtag::parse(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn mutation_response_facts_are_redacted_from_debug() {
        let etag = BRegEtag::parse("\"breg-sensitive-precondition-canary\"").unwrap();
        assert!(!format!("{etag:?}").contains("sensitive-precondition-canary"));
    }
}

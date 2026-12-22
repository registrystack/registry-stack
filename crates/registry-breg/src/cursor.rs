// SPDX-License-Identifier: Apache-2.0
//! Base Registry Engine-owned confidential keyset cursor codec.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, KeyInit, Mac};
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_crypto::xchacha_seal;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::contract::FieldTypeSource;
use crate::model::{CompiledQueryKind, CompiledQuerySortDirection};

const WIRE_VERSION: u8 = 3;
const ROOT_SECRET_MIN_BYTES: usize = 32;
const KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = xchacha_seal::NONCE_BYTES;
const TAG_BYTES: usize = xchacha_seal::TAG_BYTES;
const MAX_PAYLOAD_BYTES: usize = 8 * 1024;
const MAX_TOKEN_BYTES: usize = ((1 + NONCE_BYTES + MAX_PAYLOAD_BYTES + TAG_BYTES) * 4).div_ceil(3);
const MAX_AGE_SECONDS: u64 = 86_400;
const CURSOR_AAD: &[u8] = b"breg-cursor-v3";
const EXTERNAL_CURSOR_AAD: &[u8] = b"breg-external-cursor-v1";
const MANAGED_REFRESH_AAD: &[u8] = b"breg-managed-refresh-v1";
const AEAD_LABEL: &[u8] = b"breg-cursor-aead-key-v3";
const BINDING_LABEL: &[u8] = b"breg-cursor-binding-key-v3";

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct CursorCodec {
    aead_key: Zeroizing<[u8; KEY_BYTES]>,
    binding_key: Zeroizing<[u8; KEY_BYTES]>,
    max_age: Duration,
}

impl CursorCodec {
    pub fn new(root_secret: Zeroizing<Vec<u8>>, max_age: Duration) -> Result<Self, CursorError> {
        if root_secret.len() < ROOT_SECRET_MIN_BYTES
            || max_age.is_zero()
            || max_age.as_secs() > MAX_AGE_SECONDS
        {
            return Err(CursorError::Configuration);
        }
        Ok(Self {
            aead_key: derive_key(root_secret.as_slice(), AEAD_LABEL)?,
            binding_key: derive_key(root_secret.as_slice(), BINDING_LABEL)?,
            max_age,
        })
    }

    pub fn encode(&self, payload: &CursorPayload) -> Result<String, CursorError> {
        if payload.version != WIRE_VERSION || payload.expires_at_unix_seconds > payload.max_expiry()
        {
            return Err(CursorError::Malformed);
        }
        self.seal(CURSOR_AAD, payload)
    }

    pub(crate) fn seal_external<T: Serialize>(&self, payload: &T) -> Result<String, CursorError> {
        self.seal(EXTERNAL_CURSOR_AAD, payload)
    }

    pub(crate) fn open_external<T: serde::de::DeserializeOwned>(
        &self,
        token: &str,
    ) -> Result<T, CursorError> {
        let plaintext = self.open(EXTERNAL_CURSOR_AAD, token)?;
        serde_json::from_slice(&plaintext).map_err(|_| CursorError::Invalid)
    }

    pub(crate) fn seal_managed_refresh<T: Serialize>(
        &self,
        payload: &T,
    ) -> Result<String, CursorError> {
        self.seal(MANAGED_REFRESH_AAD, payload)
    }

    pub(crate) fn open_managed_refresh<T: serde::de::DeserializeOwned>(
        &self,
        token: &str,
    ) -> Result<T, CursorError> {
        let plaintext = self.open(MANAGED_REFRESH_AAD, token)?;
        serde_json::from_slice(&plaintext).map_err(|_| CursorError::Invalid)
    }

    pub(crate) fn max_age(&self) -> Duration {
        self.max_age
    }

    fn seal<T: Serialize>(&self, aad: &[u8], payload: &T) -> Result<String, CursorError> {
        let plaintext = serde_json::to_vec(payload).map_err(|_| CursorError::Malformed)?;
        if plaintext.is_empty() || plaintext.len() > MAX_PAYLOAD_BYTES {
            return Err(CursorError::Malformed);
        }
        let sealed = xchacha_seal::seal(&self.aead_key, aad, &plaintext)
            .map_err(|_| CursorError::Configuration)?;
        let mut envelope = Vec::with_capacity(1 + sealed.len());
        envelope.push(WIRE_VERSION);
        envelope.extend_from_slice(&sealed);
        Ok(URL_SAFE_NO_PAD.encode(envelope))
    }

    pub(crate) fn open_after_authorization(
        &self,
        token: &str,
        now_unix_seconds: u64,
        expected: impl FnOnce(&CursorPayload) -> Result<CursorBinding, CursorError>,
    ) -> Result<CursorPayload, CursorError> {
        let payload = self.decode(token, now_unix_seconds)?;
        if payload.binding != expected(&payload)? {
            return Err(CursorError::Mismatch);
        }
        Ok(payload)
    }

    fn open(&self, aad: &[u8], token: &str) -> Result<Zeroizing<Vec<u8>>, CursorError> {
        if token.is_empty() || token.len() > MAX_TOKEN_BYTES {
            return Err(CursorError::Invalid);
        }
        let envelope = URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|_| CursorError::Invalid)?;
        if envelope.len() <= 1 + NONCE_BYTES + TAG_BYTES
            || envelope.len() > 1 + NONCE_BYTES + MAX_PAYLOAD_BYTES + TAG_BYTES
            || envelope[0] != WIRE_VERSION
        {
            return Err(CursorError::Invalid);
        }
        let plaintext = xchacha_seal::open(&self.aead_key, aad, &envelope[1..])
            .map_err(|_| CursorError::Invalid)?;
        if plaintext.is_empty() || plaintext.len() > MAX_PAYLOAD_BYTES {
            return Err(CursorError::Invalid);
        }
        Ok(plaintext)
    }

    fn decode(&self, token: &str, now_unix_seconds: u64) -> Result<CursorPayload, CursorError> {
        let plaintext = self.open(CURSOR_AAD, token)?;
        let payload: CursorPayload =
            serde_json::from_slice(&plaintext).map_err(|_| CursorError::Invalid)?;
        if payload.version != WIRE_VERSION {
            return Err(CursorError::Invalid);
        }
        if payload
            .issued_at_unix_seconds
            .checked_add(self.max_age.as_secs())
            .filter(|max| payload.expires_at_unix_seconds <= *max)
            .is_none()
        {
            return Err(CursorError::Invalid);
        }
        if payload.expires_at_unix_seconds <= now_unix_seconds {
            return Err(CursorError::Expired);
        }
        Ok(payload)
    }

    pub fn new_payload(
        &self,
        issued_at_unix_seconds: u64,
        binding: CursorBinding,
        query: CursorQuery,
        continuation: CursorContinuation,
    ) -> Result<CursorPayload, CursorError> {
        let expires_at_unix_seconds = issued_at_unix_seconds
            .checked_add(self.max_age.as_secs())
            .ok_or(CursorError::Configuration)?;
        Ok(CursorPayload {
            version: WIRE_VERSION,
            issued_at_unix_seconds,
            expires_at_unix_seconds,
            binding,
            query,
            continuation,
        })
    }

    pub fn binding_digest(
        &self,
        domain: &'static [u8],
        value: &Value,
    ) -> Result<String, CursorError> {
        let bytes = canonicalize_json(value).map_err(|_| CursorError::Malformed)?;
        self.binding_digest_bytes(domain, &bytes)
    }

    pub fn binding_digest_bytes(
        &self,
        domain: &'static [u8],
        value: &[u8],
    ) -> Result<String, CursorError> {
        let mut mac = HmacSha256::new_from_slice(self.binding_key.as_slice())
            .map_err(|_| CursorError::Configuration)?;
        mac.update(domain);
        mac.update(&[0]);
        mac.update(value);
        Ok(format!(
            "hmac-sha256:{}",
            hex::encode(mac.finalize().into_bytes())
        ))
    }
}

impl fmt::Debug for CursorCodec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CursorCodec")
            .field("aead_key", &"<redacted>")
            .field("binding_key", &"<redacted>")
            .field("max_age", &self.max_age)
            .finish()
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CursorPayload {
    pub(crate) version: u8,
    pub(crate) issued_at_unix_seconds: u64,
    pub(crate) expires_at_unix_seconds: u64,
    pub(crate) binding: CursorBinding,
    pub(crate) query: CursorQuery,
    pub(crate) continuation: CursorContinuation,
}

impl CursorPayload {
    fn max_expiry(&self) -> u64 {
        self.issued_at_unix_seconds.saturating_add(MAX_AGE_SECONDS)
    }
}

impl fmt::Debug for CursorPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CursorPayload")
            .field("version", &self.version)
            .field("issued_at_unix_seconds", &self.issued_at_unix_seconds)
            .field("expires_at_unix_seconds", &self.expires_at_unix_seconds)
            .field("binding", &self.binding)
            .field("query", &"<redacted>")
            .field("continuation", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CursorBinding {
    pub(crate) package_revision: String,
    pub(crate) schema_fingerprint: String,
    pub(crate) registry_revision: String,
    pub(crate) route_id: String,
    pub(crate) query_operation_id: String,
    pub(crate) query_kind: CompiledQueryKind,
    pub(crate) selected_profile: String,
    pub(crate) principal_reference: Option<String>,
    pub(crate) purpose_reference: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) acting_for_reference: Option<String>,
    pub(crate) row_boundary_reference: String,
    pub(crate) projection_reference: String,
    pub(crate) query_reference: String,
    pub(crate) sort_reference: String,
    pub(crate) scope_reference: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) spatial_reference: Option<String>,
    #[serde(default)]
    pub(crate) representation: CursorRepresentation,
    #[serde(default)]
    pub(crate) adapter: CursorAdapter,
    pub(crate) page_size: u16,
    #[serde(default)]
    pub(crate) include_count: bool,
    pub(crate) temporal_instant: Option<String>,
    pub(crate) selected_fields: Vec<String>,
}

impl fmt::Debug for CursorBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CursorBinding")
            .field("package_revision", &self.package_revision)
            .field("schema_fingerprint", &self.schema_fingerprint)
            .field("registry_revision", &self.registry_revision)
            .field("route_id", &self.route_id)
            .field("query_operation_id", &self.query_operation_id)
            .field("query_kind", &self.query_kind)
            .field("selected_profile", &self.selected_profile)
            .field(
                "principal_reference",
                &self.principal_reference.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "purpose_reference",
                &self.purpose_reference.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "acting_for_reference",
                &self.acting_for_reference.as_ref().map(|_| "<redacted>"),
            )
            .field("row_boundary_reference", &"<redacted>")
            .field("projection_reference", &"<redacted>")
            .field("query_reference", &"<redacted>")
            .field("sort_reference", &"<redacted>")
            .field("scope_reference", &"<redacted>")
            .field(
                "spatial_reference",
                &self.spatial_reference.as_ref().map(|_| "<redacted>"),
            )
            .field("representation", &self.representation)
            .field("adapter", &self.adapter)
            .field("page_size", &self.page_size)
            .field("include_count", &self.include_count)
            .field(
                "temporal_instant",
                &self.temporal_instant.as_ref().map(|_| "<redacted>"),
            )
            .field("selected_fields", &self.selected_fields)
            .finish()
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CursorQuery {
    pub(crate) projection: Vec<CursorProjectionField>,
    pub(crate) filter: Option<CursorFilterExpr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) spatial: Option<CursorSpatialQuery>,
    pub(crate) order: Option<CursorOrderClause>,
    pub(crate) include_count: bool,
    pub(crate) page_size: u16,
    pub(crate) temporal_instant: Option<String>,
    pub(crate) scope: CursorQueryScope,
    /// The Actions reported beside each Record, in request order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) included_actions: Vec<String>,
}

impl fmt::Debug for CursorQuery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CursorQuery(<redacted>)")
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CursorRepresentation {
    #[default]
    Json,
    JsonLd,
    GeoJson,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CursorAdapter {
    #[default]
    Native,
    Gis,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CursorSpatialQuery {
    pub(crate) bbox: CursorBboxQuery,
}

impl fmt::Debug for CursorSpatialQuery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CursorSpatialQuery(<redacted>)")
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CursorBboxQuery {
    pub(crate) geometry_field: String,
    pub(crate) west: String,
    pub(crate) south: String,
    pub(crate) east: String,
    pub(crate) north: String,
    pub(crate) maximum_longitude_span_degrees: String,
    pub(crate) maximum_latitude_span_degrees: String,
}

impl fmt::Debug for CursorBboxQuery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CursorBboxQuery")
            .field("geometry_field", &self.geometry_field)
            .field("coordinates", &"<redacted>")
            .field("maximum_longitude_span_degrees", &"<redacted>")
            .field("maximum_latitude_span_degrees", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CursorProjectionField {
    pub(crate) field_id: String,
    pub(crate) field_type: FieldTypeSource,
}

impl fmt::Debug for CursorProjectionField {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CursorProjectionField")
            .field("field_id", &self.field_id)
            .field("field_type", &self.field_type)
            .finish()
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", tag = "kind", deny_unknown_fields)]
pub enum CursorFilterExpr {
    Binary {
        op: CursorLogicalOp,
        left: Box<CursorFilterExpr>,
        right: Box<CursorFilterExpr>,
    },
    Not {
        expr: Box<CursorFilterExpr>,
    },
    Group {
        expr: Box<CursorFilterExpr>,
    },
    Predicate {
        predicate: CursorFilterPredicate,
    },
}

impl fmt::Debug for CursorFilterExpr {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CursorFilterExpr(<redacted>)")
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CursorLogicalOp {
    And,
    Or,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CursorFilterPredicate {
    pub(crate) field_id: String,
    pub(crate) field_type: FieldTypeSource,
    pub(crate) operator: CursorFilterOperator,
    pub(crate) values: Vec<String>,
}

impl fmt::Debug for CursorFilterPredicate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CursorFilterPredicate")
            .field("field_id", &self.field_id)
            .field("field_type", &self.field_type)
            .field("operator", &self.operator)
            .field("values", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CursorFilterOperator {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    In,
    IsNull,
    IsNotNull,
    StartsWith,
    Contains,
    Within,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CursorOrderClause {
    pub(crate) field_id: String,
    pub(crate) field_type: FieldTypeSource,
    pub(crate) direction: CompiledQuerySortDirection,
}

impl fmt::Debug for CursorOrderClause {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CursorOrderClause")
            .field("field_id", &self.field_id)
            .field("field_type", &self.field_type)
            .field("direction", &self.direction)
            .finish()
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", tag = "kind", deny_unknown_fields)]
pub enum CursorQueryScope {
    Collection {},
    Relationship {
        path_id: String,
        root_id: String,
    },
    /// `None` is accepted only on a first-page plan, before the historical
    /// reader captures a committed reference. Every issued cursor contains it.
    Snapshot {
        reference: Option<String>,
    },
}

impl fmt::Debug for CursorQueryScope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Collection {} => formatter.write_str("Collection"),
            Self::Snapshot { reference } => formatter
                .debug_struct("Snapshot")
                .field("reference", &reference.as_ref().map(|_| "<redacted>"))
                .finish(),
            Self::Relationship {
                path_id,
                root_id: _,
            } => formatter
                .debug_struct("Relationship")
                .field("path_id", path_id)
                .field("root_id", &"<redacted>")
                .finish(),
        }
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CursorContinuation {
    pub(crate) last_record_id: String,
    pub(crate) sort_value: Option<String>,
}

impl fmt::Debug for CursorContinuation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CursorContinuation(<redacted>)")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CursorError {
    #[error("cursor configuration is invalid")]
    Configuration,
    #[error("cursor is malformed")]
    Malformed,
    #[error("cursor is invalid")]
    Invalid,
    #[error("cursor is expired")]
    Expired,
    #[error("cursor does not match this request")]
    Mismatch,
}

pub fn now_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn derive_key(secret: &[u8], label: &[u8]) -> Result<Zeroizing<[u8; KEY_BYTES]>, CursorError> {
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| CursorError::Configuration)?;
    mac.update(label);
    Ok(Zeroizing::new(mac.finalize().into_bytes().into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chacha20poly1305::aead::{Aead, Payload};
    use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};

    #[test]
    fn external_cursor_is_bounded_and_has_a_separate_encryption_context() {
        let codec = codec();
        let value = serde_json::json!({"sourceKey": "fixture-sensitive-id"});
        let token = codec.seal_external(&value).unwrap();
        assert!(!token.contains("fixture-sensitive-id"));
        assert_eq!(codec.open_external::<Value>(&token).unwrap(), value);
        assert!(codec.open(CURSOR_AAD, &token).is_err());
        assert!(codec.seal_external(&"x".repeat(MAX_PAYLOAD_BYTES)).is_err());
    }

    fn codec() -> CursorCodec {
        CursorCodec::new(Zeroizing::new(vec![0x51; 32]), Duration::from_secs(60))
            .expect("cursor codec accepts strong test secret")
    }

    fn binding() -> CursorBinding {
        CursorBinding {
            package_revision: "package-a".to_owned(),
            schema_fingerprint: "schema-a".to_owned(),
            registry_revision: "registry-a".to_owned(),
            route_id: "records.asset.list".to_owned(),
            query_operation_id: "records.asset.operator.list".to_owned(),
            query_kind: CompiledQueryKind::List,
            selected_profile: "operator".to_owned(),
            principal_reference: Some("hmac-sha256:principal".to_owned()),
            purpose_reference: Some("hmac-sha256:purpose".to_owned()),
            acting_for_reference: None,
            row_boundary_reference: "hmac-sha256:row-boundary".to_owned(),
            projection_reference: "hmac-sha256:projection".to_owned(),
            query_reference: "hmac-sha256:query".to_owned(),
            sort_reference: "hmac-sha256:sort".to_owned(),
            scope_reference: "hmac-sha256:scope".to_owned(),
            page_size: 50,
            include_count: false,
            temporal_instant: Some("2026-01-01T00:00:00Z".to_owned()),
            selected_fields: vec!["label".to_owned()],
            spatial_reference: None,
            representation: CursorRepresentation::Json,
            adapter: CursorAdapter::Native,
        }
    }

    fn payload() -> CursorPayload {
        CursorPayload {
            version: WIRE_VERSION,
            issued_at_unix_seconds: 1_000,
            expires_at_unix_seconds: 1_060,
            binding: binding(),
            query: CursorQuery {
                projection: vec![CursorProjectionField {
                    field_id: "label".to_owned(),
                    field_type: FieldTypeSource::String {
                        min_length: 0,
                        max_length: 80,
                    },
                }],
                filter: Some(CursorFilterExpr::Predicate {
                    predicate: CursorFilterPredicate {
                        field_id: "label".to_owned(),
                        field_type: FieldTypeSource::String {
                            min_length: 0,
                            max_length: 80,
                        },
                        operator: CursorFilterOperator::StartsWith,
                        values: vec!["al".to_owned()],
                    },
                }),
                spatial: None,
                order: Some(CursorOrderClause {
                    field_id: "label".to_owned(),
                    field_type: FieldTypeSource::String {
                        min_length: 0,
                        max_length: 80,
                    },
                    direction: CompiledQuerySortDirection::Asc,
                }),
                include_count: false,
                page_size: 50,
                temporal_instant: Some("2026-01-01T00:00:00Z".to_owned()),
                scope: CursorQueryScope::Collection {},
                included_actions: Vec::new(),
            },
            continuation: CursorContinuation {
                last_record_id: "00000000-0000-4000-8000-000000000001".to_owned(),
                sort_value: Some("alpha".to_owned()),
            },
        }
    }

    #[test]
    fn cursor_codec_conceals_payload_and_uses_fresh_nonces() {
        let codec = codec();
        let payload = payload();
        let first = codec.encode(&payload).expect("first cursor encodes");
        let second = codec.encode(&payload).expect("second cursor encodes");
        assert_ne!(first, second);
        for token in [&first, &second] {
            assert!(!token.contains("package-a"));
            assert!(!token.contains("principal"));
            let envelope = URL_SAFE_NO_PAD.decode(token).expect("cursor is base64url");
            let envelope_text = String::from_utf8_lossy(&envelope);
            assert!(!envelope_text.contains("package-a"));
            assert!(!envelope_text.contains("principal"));
            assert!(!envelope_text.contains("alpha"));
            assert_eq!(codec.decode(token, 1_001).expect("cursor decodes"), payload);
        }
    }

    #[test]
    fn largest_issued_cursor_is_accepted_by_the_read_query_and_client() {
        let codec = codec();
        let mut payload = payload();
        payload.continuation.sort_value = Some(String::new());
        let fixed_bytes = serde_json::to_vec(&payload)
            .expect("payload serializes")
            .len();
        payload.continuation.sort_value = Some("a".repeat(MAX_PAYLOAD_BYTES - fixed_bytes));
        assert_eq!(
            serde_json::to_vec(&payload)
                .expect("payload serializes")
                .len(),
            MAX_PAYLOAD_BYTES
        );
        let token = codec.encode(&payload).expect("maximum payload encodes");
        assert_eq!(token.len(), 10_978);
        assert_eq!(token.len(), MAX_TOKEN_BYTES);
        assert_eq!(token.len(), crate::query::MAX_CURSOR_TOKEN_BYTES);
        assert!(codec.decode(&token, 1_001).is_ok());
        assert!(crate::query::parse_read_query([("cursor", token.as_str())]).is_ok());
        assert!(registry_breg_client::BRegContinuation::try_from_projection(
            registry_breg_client::BRegContinuationProjection {
                route: "assets".to_owned(),
                cursor: token,
                format: registry_breg_client::BRegRecordFormat::Json,
                access_profile: Some("operator".to_owned()),
                registry_identifier: "registry".to_owned(),
                dataset_identifier: "dataset".to_owned(),
                record_type_identifier: "asset".to_owned(),
            }
        )
        .is_ok());
    }

    #[test]
    fn cursor_codec_refuses_tamper_expiry_and_size_bounds() {
        assert!(CursorCodec::new(Zeroizing::new(vec![0x51; 31]), Duration::from_secs(60)).is_err());
        assert!(
            CursorCodec::new(Zeroizing::new(vec![0x51; 32]), Duration::from_secs(86_401)).is_err()
        );
        let codec = codec();
        let token = codec.encode(&payload()).expect("cursor encodes");
        let mut tampered = token.into_bytes();
        let last = tampered.len() - 1;
        tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).expect("base64url remains UTF-8");
        assert!(matches!(
            codec.decode(&tampered, 1_001),
            Err(CursorError::Invalid)
        ));
        let expired = codec.encode(&payload()).expect("cursor encodes");
        assert!(matches!(
            codec.decode(&expired, 1_061),
            Err(CursorError::Expired)
        ));

        let mut too_large = payload();
        too_large.continuation.sort_value = Some("x".repeat(MAX_PAYLOAD_BYTES));
        assert!(matches!(
            codec.encode(&too_large),
            Err(CursorError::Malformed)
        ));
        assert!(matches!(
            codec.decode(&"A".repeat(MAX_TOKEN_BYTES + 1), 1),
            Err(CursorError::Invalid)
        ));
    }

    #[test]
    fn cursor_binding_mismatch_cases_are_separate_and_value_free() {
        let codec = codec();
        let expected = binding();
        let token = codec.encode(&payload()).expect("cursor encodes");
        let cases = [
            {
                let mut value = expected.clone();
                value.package_revision = "package-b".to_owned();
                value
            },
            {
                let mut value = expected.clone();
                value.schema_fingerprint = "schema-b".to_owned();
                value
            },
            {
                let mut value = expected.clone();
                value.registry_revision = "registry-b".to_owned();
                value
            },
            {
                let mut value = expected.clone();
                value.route_id = "records.asset.current".to_owned();
                value
            },
            {
                let mut value = expected.clone();
                value.query_operation_id = "records.asset.operator.current".to_owned();
                value
            },
            {
                let mut value = expected.clone();
                value.selected_profile = "public".to_owned();
                value
            },
            {
                let mut value = expected.clone();
                value.principal_reference = Some("hmac-sha256:other-principal".to_owned());
                value
            },
            {
                let mut value = expected.clone();
                value.purpose_reference = None;
                value
            },
            {
                let mut value = expected.clone();
                value.row_boundary_reference = "hmac-sha256:other-row".to_owned();
                value
            },
            {
                let mut value = expected.clone();
                value.projection_reference = "hmac-sha256:other-projection".to_owned();
                value
            },
            {
                let mut value = expected.clone();
                value.query_reference = "hmac-sha256:other-query".to_owned();
                value
            },
            {
                let mut value = expected.clone();
                value.sort_reference = "hmac-sha256:other-sort".to_owned();
                value
            },
            {
                let mut value = expected.clone();
                value.scope_reference = "hmac-sha256:other-scope".to_owned();
                value
            },
            {
                let mut value = expected.clone();
                value.spatial_reference = Some("hmac-sha256:other-spatial".to_owned());
                value
            },
            {
                let mut value = expected.clone();
                value.representation = CursorRepresentation::GeoJson;
                value
            },
            {
                let mut value = expected.clone();
                value.adapter = CursorAdapter::Gis;
                value
            },
            {
                let mut value = expected.clone();
                value.page_size = 51;
                value
            },
            {
                let mut value = expected.clone();
                value.temporal_instant = Some("2026-01-02T00:00:00Z".to_owned());
                value
            },
        ];
        for actual in cases {
            assert!(matches!(
                codec.open_after_authorization(&token, 1_001, |_| Ok(actual)),
                Err(CursorError::Mismatch)
            ));
        }
        assert_eq!(format!("{:?}", CursorError::Mismatch), "Mismatch");
        let opened = codec
            .open_after_authorization(&token, 1_001, |_| Ok(expected))
            .expect("matching authorized binding opens cursor");
        assert_eq!(opened.continuation.sort_value.as_deref(), Some("alpha"));
    }

    // Cursors sealed by the codec at wire version 3 with the fixed nonces
    // below, under root secret `[0x51; 32]`, for `payload()`. They pin the
    // wire format: `version || nonce || ciphertext || tag`, associated data
    // `breg-cursor-v3`, key derived from the root secret.
    const GOLDEN_NONCE_11: &str = include_str!("../tests/golden/cursor-nonce-11.txt");
    const GOLDEN_NONCE_A5: &str = include_str!("../tests/golden/cursor-nonce-a5.txt");

    /// The wire format sealed with a chosen nonce, written against the AEAD
    /// crate directly so it does not depend on the codec's own sealing.
    fn seal_independently(codec: &CursorCodec, payload: &CursorPayload, nonce: u8) -> String {
        let cipher = XChaCha20Poly1305::new_from_slice(codec.aead_key.as_slice())
            .expect("the derived key has the cipher's length");
        let nonce = [nonce; NONCE_BYTES];
        let ciphertext = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: serde_json::to_vec(payload)
                        .expect("payload serializes")
                        .as_slice(),
                    aad: CURSOR_AAD,
                },
            )
            .expect("the payload seals");
        let mut envelope = vec![WIRE_VERSION];
        envelope.extend_from_slice(&nonce);
        envelope.extend_from_slice(&ciphertext);
        URL_SAFE_NO_PAD.encode(envelope)
    }

    fn reencode(wire: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(wire)
    }

    const GOLDENS: [(&str, u8); 2] = [(GOLDEN_NONCE_11, 0x11), (GOLDEN_NONCE_A5, 0xA5)];

    #[test]
    fn golden_cursors_open_to_their_payload() {
        let codec = codec();
        for (token, nonce) in GOLDENS {
            let wire = URL_SAFE_NO_PAD.decode(token).expect("golden is base64url");
            assert_eq!(wire[0], WIRE_VERSION);
            assert_eq!(wire[1..=NONCE_BYTES], [nonce; NONCE_BYTES]);
            let query = crate::query::parse_read_query([("cursor", token)])
                .expect("preexisting cursor can be carried by the canonical parameter");
            assert!(matches!(
                query.mode,
                crate::query::ParsedReadQueryMode::SkipToken { token: parsed } if parsed == token
            ));
            assert!(crate::query::parse_read_query([("$skiptoken", token)]).is_err());
            assert_eq!(codec.decode(token, 1_001).expect("golden opens"), payload());
        }
    }

    #[test]
    fn golden_cursors_are_what_an_independent_sealer_produces() {
        let codec = codec();
        for (token, nonce) in GOLDENS {
            assert_eq!(seal_independently(&codec, &payload(), nonce), token);
        }
    }

    #[test]
    fn golden_cursors_refuse_another_root_secret() {
        // The cursor key is derived from one root secret and the codec holds
        // no previous key, so a rotated secret orphans issued cursors.
        let rotated = CursorCodec::new(Zeroizing::new(vec![0x52; 32]), Duration::from_secs(60))
            .expect("a strong secret");
        for (token, _) in GOLDENS {
            assert!(matches!(
                rotated.decode(token, 1_001),
                Err(CursorError::Invalid)
            ));
        }
    }

    #[test]
    fn golden_cursors_refuse_expiry_binding_and_every_malformation() {
        let codec = codec();
        let (token, _) = GOLDENS[0];
        assert!(codec.decode(token, 1_059).is_ok());
        assert!(matches!(
            codec.decode(token, 1_060),
            Err(CursorError::Expired)
        ));
        let mut other = binding();
        other.package_revision = "package-b".to_owned();
        assert!(matches!(
            codec.open_after_authorization(token, 1_001, |_| Ok(other)),
            Err(CursorError::Mismatch)
        ));

        let wire = URL_SAFE_NO_PAD.decode(token).expect("golden is base64url");
        let flipped = |index: usize| {
            let mut altered = wire.clone();
            altered[index] ^= 1;
            reencode(&altered)
        };
        for (what, altered) in [
            ("version byte", flipped(0)),
            ("first nonce byte", flipped(1)),
            ("last nonce byte", flipped(NONCE_BYTES)),
            ("first ciphertext byte", flipped(1 + NONCE_BYTES)),
            ("last tag byte", flipped(wire.len() - 1)),
            ("truncated", reencode(&wire[..wire.len() - 1])),
            ("extended", reencode(&[wire.as_slice(), &[0]].concat())),
            ("header only", reencode(&wire[..1 + NONCE_BYTES])),
            (
                "header and tag only",
                reencode(&wire[..1 + NONCE_BYTES + TAG_BYTES]),
            ),
            ("empty", String::new()),
            ("not base64url", format!("{token}!")),
            ("padded", format!("{token}=")),
            ("over the token bound", "A".repeat(MAX_TOKEN_BYTES + 1)),
        ] {
            assert!(
                matches!(codec.decode(&altered, 1_001), Err(CursorError::Invalid)),
                "{what}"
            );
        }
    }

    #[test]
    fn encoded_cursors_use_the_documented_layout_and_a_fresh_nonce_each() {
        let codec = codec();
        let first = codec.encode(&payload()).expect("encodes");
        let second = codec.encode(&payload()).expect("encodes");
        let plaintext_bytes = serde_json::to_vec(&payload()).expect("serializes").len();
        let wires = [&first, &second].map(|token| {
            let wire = URL_SAFE_NO_PAD.decode(token).expect("base64url");
            assert_eq!(wire[0], WIRE_VERSION);
            assert_eq!(wire.len(), 1 + NONCE_BYTES + plaintext_bytes + TAG_BYTES);
            wire
        });
        assert_ne!(wires[0][1..=NONCE_BYTES], wires[1][1..=NONCE_BYTES]);
    }
}

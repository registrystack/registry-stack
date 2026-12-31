// SPDX-License-Identifier: Apache-2.0
//! Thin client for the Document Generation HTTP adapter. Rendering and sealing are one
//! exchange each, sent without an `Idempotency-Key`: neither route promises
//! deduplication.
use base64::Engine as _;
use registry_platform_canonical_json::parse_json_strict;
use registry_platform_httpsec::{response_trace_id, ProblemDocument, TraceContext};
use registry_platform_httputil::client::{
    build_client, read_failure_kind, send_failure_kind, OutboundOptions, ServiceBaseUrl,
};
use registry_platform_httputil::{read_bounded, validate_response_headers, ResponseHeaderError};
use reqwest::{
    header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE},
    StatusCode,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use std::{fmt, time::Duration};
use url::Url;

pub use registry_platform_httputil::client::{BearerToken, TransportKind};
pub use registry_platform_httputil::PeerPolicy;

// The server permits 32 pointers of 256 Unicode scalar values. JSON escaping
// uses at most six bytes per scalar, leaving room for the fixed problem fields.
const MAXIMUM_PROBLEM_BYTES: u64 = 64 * 1024;

/// How a pinned document type compares with what the service offers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DocumentTypeFit {
    /// The package, document type, version and locale are the pinned ones.
    Active,
    /// The service serves another package, named `sha256:<hex>`.
    OtherPackage { served: String },
    /// The pinned package has no such document type, version or locale.
    NotOffered,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DocumentGenerationClientConfig {
    pub base_url: String,
    #[serde(default = "attempt_timeout")]
    pub attempt_timeout_milliseconds: u64,
    #[serde(default = "connect_timeout")]
    pub connect_timeout_milliseconds: u64,
    #[serde(default = "response_limit")]
    pub maximum_response_bytes: u64,
    #[serde(default)]
    pub trusted_root_certificates: Option<String>,
}
fn attempt_timeout() -> u64 {
    30_000
}
fn connect_timeout() -> u64 {
    10_000
}
fn response_limit() -> u64 {
    16 * 1024 * 1024
}
impl DocumentGenerationClientConfig {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            attempt_timeout_milliseconds: attempt_timeout(),
            connect_timeout_milliseconds: connect_timeout(),
            maximum_response_bytes: response_limit(),
            trusted_root_certificates: None,
        }
    }
}

/// A rendered document. A member the server adds later is ignored; the
/// members below are checked before the document is returned. Every digest
/// is labelled, `sha256:<hex>`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RenderedDocument {
    pub pdf_base64: String,
    /// SHA-256 over the PDF, checked against the bytes.
    pub pdf_digest: String,
    /// SHA-256 over the canonical request envelope the template read.
    pub data_digest: String,
    pub document_version: String,
    pub warnings: Vec<String>,
}

/// The PAdES level of a seal, as the server names it in `seal.level`: the
/// baseline level as ETSI EN 319 142-1 writes it, `B-B` or `B-T`. A level
/// this client does not know is refused as `protocol`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub enum SealLevel {
    /// PAdES baseline B (no timestamp).
    #[serde(rename = "B-B")]
    BaselineB,
    /// PAdES baseline T (signature timestamp).
    #[serde(rename = "B-T")]
    BaselineT,
}
impl SealLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BaselineB => "B-B",
            Self::BaselineT => "B-T",
        }
    }
}

/// The facts the server reports about a seal; none is verified by the client
/// beyond shape and consistency with the level.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SealFacts {
    pub id: String,
    pub level: SealLevel,
    /// SHA-256 over the seal certificate's DER, `sha256:<hex>`.
    pub certificate_digest: String,
    /// The timestamp authority's `genTime`, RFC 3339 at the precision the
    /// authority gave; present exactly at level `B-T`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamped_at: Option<String>,
    /// Whether the server declares `assuranceProfile: local`: a test
    /// seal's documents are not official.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub test_only: bool,
}

/// A sealed document. Every digest is labelled, `sha256:<hex>`. There is no
/// `pdfDigest`: `document_digest` covers the first revision (the rendered
/// document) and `signed_file_digest` the whole signed file in `pdf`.
/// `package_digest` is the package the server rendered from, in the form
/// `package.expectedDigest` takes, so a caller holding only `document-generation:seal` can
/// pin it. It serializes with the member names the server sends, `pdf` as
/// `pdfBase64`, which is the shape the language bindings return.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SealedDocument {
    #[serde(rename = "pdfBase64", serialize_with = "serialize_base64")]
    pub pdf: Vec<u8>,
    pub document_digest: String,
    pub signed_file_digest: String,
    pub data_digest: String,
    pub document_version: String,
    pub package_digest: String,
    pub warnings: Vec<String>,
    pub seal: SealFacts,
}

fn serialize_base64<S: serde::Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&base64::engine::general_purpose::STANDARD.encode(bytes))
}

/// The sealed answer as sent. A member the server adds later is ignored,
/// except `pdfDigest`, which the sealed contract excludes.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SealedWire {
    pdf_base64: String,
    document_digest: String,
    signed_file_digest: String,
    data_digest: String,
    document_version: String,
    package_digest: String,
    warnings: Vec<String>,
    seal: SealWire,
    #[serde(default)]
    pdf_digest: Option<Value>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SealWire {
    id: String,
    level: String,
    certificate_digest: String,
    #[serde(default)]
    timestamped_at: Option<String>,
    #[serde(default)]
    test_only: bool,
}

#[derive(Clone, Debug, Serialize, thiserror::Error)]
#[error("Registry Document Generation client failed ({kind})")]
#[serde(rename_all = "camelCase")]
pub struct DocumentGenerationClientError {
    pub kind: &'static str,
    outcome_unknown: bool,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_transport_kind"
    )]
    pub transport_kind: Option<TransportKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
}
fn error(kind: &'static str) -> DocumentGenerationClientError {
    DocumentGenerationClientError {
        kind,
        outcome_unknown: matches!(kind, "protocol" | "development-peer"),
        transport_kind: None,
        status: None,
        code: None,
        trace_id: None,
    }
}

/// An answer that breaks the contract. Without a trace it did not come from the
/// service, but from something in front of it.
fn protocol(status: StatusCode) -> DocumentGenerationClientError {
    DocumentGenerationClientError {
        status: Some(status.as_u16()),
        ..error("protocol")
    }
}

fn serialize_transport_kind<S: serde::Serializer>(
    kind: &Option<TransportKind>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    kind.map(|kind| kind.kind()).serialize(serializer)
}

fn transport_error(kind: TransportKind) -> DocumentGenerationClientError {
    DocumentGenerationClientError {
        outcome_unknown: kind != TransportKind::Connect,
        transport_kind: Some(kind),
        ..error("transport")
    }
}

impl DocumentGenerationClientError {
    /// A local argument refusal, before an HTTP exchange.
    pub fn invalid_request() -> Self {
        error("invalid-request")
    }

    /// Whether the exchange may have completed on the server although the
    /// client has no valid answer: a timeout or broken exchange after the
    /// connection was made, or an answer that broke the protocol. A refused
    /// connection and a typed problem are known failures. The client never
    /// resends; after a seal whose outcome is unknown, the caller decides
    /// whether another sealed file is wanted.
    #[must_use]
    pub fn is_outcome_unknown(&self) -> bool {
        self.outcome_unknown
    }
}

pub struct DocumentGenerationClient {
    trace: Option<TraceContext>,
    peer_policy: PeerPolicy,
    http: reqwest::Client,
    base_url: ServiceBaseUrl,
    maximum_response_bytes: u64,
}
impl fmt::Debug for DocumentGenerationClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DocumentGenerationClient")
            .finish_non_exhaustive()
    }
}
impl DocumentGenerationClient {
    /// Scope render and seal calls to one inbound request.
    /// Forward only the validated `traceparent`. Pass `None` to clear the context.
    /// The original client is unchanged.
    #[must_use]
    pub fn with_trace_context(&self, trace: Option<&TraceContext>) -> Self {
        Self {
            trace: trace.cloned(),
            peer_policy: self.peer_policy,
            http: self.http.clone(),
            base_url: self.base_url.clone(),
            maximum_response_bytes: self.maximum_response_bytes,
        }
    }

    pub fn new_without_peer_policy(
        config: DocumentGenerationClientConfig,
    ) -> Result<Self, DocumentGenerationClientError> {
        Self::new(config, PeerPolicy::RefuseDevelopmentPeer)
    }

    pub fn new(
        config: DocumentGenerationClientConfig,
        peer_policy: PeerPolicy,
    ) -> Result<Self, DocumentGenerationClientError> {
        if !(1..=300_000).contains(&config.attempt_timeout_milliseconds)
            || !(1..=300_000).contains(&config.connect_timeout_milliseconds)
            || !(1024..=32 * 1024 * 1024).contains(&config.maximum_response_bytes)
        {
            return Err(error("configuration"));
        }
        let base_url =
            ServiceBaseUrl::new(Url::parse(&config.base_url).map_err(|_| error("configuration"))?)
                .map_err(|_| error("configuration"))?;
        let http = build_client(OutboundOptions {
            request_timeout: Duration::from_millis(config.attempt_timeout_milliseconds),
            connect_timeout: Duration::from_millis(config.connect_timeout_milliseconds),
            user_agent: None,
            trusted_root_certificates: config
                .trusted_root_certificates
                .as_deref()
                .map(str::as_bytes),
        })
        .map_err(|_| error("configuration"))?;
        Ok(Self {
            trace: None,
            peer_policy,
            http,
            base_url,
            maximum_response_bytes: config.maximum_response_bytes,
        })
    }

    /// Validate before token acquisition in a language facade. No network effects.
    pub fn validate_request(
        document_type: &str,
        request: &Value,
    ) -> Result<Vec<u8>, DocumentGenerationClientError> {
        if document_type.is_empty()
            || document_type.len() > 64
            || !document_type
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(error("invalid-request"));
        }
        let object = request
            .as_object()
            .ok_or_else(|| error("invalid-request"))?;
        if object
            .keys()
            .any(|key| !["locale", "issuedAt", "data", "assets"].contains(&key.as_str()))
            || object
                .get("issuedAt")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
            || !object.contains_key("data")
            || object.get("locale").is_some_and(|value| !value.is_string())
            || object.get("assets").is_some_and(|value| !value.is_object())
        {
            return Err(error("invalid-request"));
        }
        let bytes = serde_json::to_vec(request).map_err(|_| error("invalid-request"))?;
        if bytes.len() > 8 * 1024 * 1024 {
            return Err(error("invalid-request"));
        }
        chrono::DateTime::parse_from_rfc3339(
            object["issuedAt"].as_str().expect("validated string"),
        )
        .map_err(|_| error("invalid-request"))?;
        if let Some(assets) = object.get("assets").and_then(Value::as_object) {
            let mut total = 0usize;
            for (name, encoded) in assets {
                if name.is_empty()
                    || !name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
                {
                    return Err(error("invalid-request"));
                }
                let encoded = encoded.as_str().ok_or_else(|| error("invalid-request"))?;
                const MAXIMUM_ASSET_BYTES: usize = 2 * 1024 * 1024;
                if encoded.len() > MAXIMUM_ASSET_BYTES.div_ceil(3) * 4 {
                    return Err(error("invalid-request"));
                }
                let asset = base64::engine::general_purpose::STANDARD
                    .decode(encoded)
                    .map_err(|_| error("invalid-request"))?;
                total = total
                    .checked_add(asset.len())
                    .ok_or_else(|| error("invalid-request"))?;
                let jpeg = asset.len() > 3 && asset.starts_with(&[0xff, 0xd8]);
                let png = asset.len() > 8
                    && asset.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
                if asset.len() > MAXIMUM_ASSET_BYTES || total > 8 * 1024 * 1024 || !(jpeg || png) {
                    return Err(error("invalid-request"));
                }
            }
        }
        Ok(bytes)
    }

    /// Render once with a caller-acquired credential for this Document Generation resource.
    pub async fn render(
        &self,
        token: &BearerToken,
        document_type: &str,
        request: &Value,
    ) -> Result<RenderedDocument, DocumentGenerationClientError> {
        self.render_checked(token, document_type, request, None)
            .await
    }

    /// Require the exact activated template package and version and a digest
    /// of the bytes sent. A server missing either digest fails closed.
    pub async fn render_pinned(
        &self,
        token: &BearerToken,
        document_type: &str,
        version: u32,
        package_digest: &str,
        request: &Value,
    ) -> Result<RenderedDocument, DocumentGenerationClientError> {
        if version == 0 || digest_hex(package_digest).is_none() {
            return Err(error("invalid-request"));
        }
        self.render_checked(
            token,
            document_type,
            request,
            Some((version, package_digest)),
        )
        .await
    }

    async fn render_checked(
        &self,
        token: &BearerToken,
        document_type: &str,
        request: &Value,
        pin: Option<(u32, &str)>,
    ) -> Result<RenderedDocument, DocumentGenerationClientError> {
        let body = Self::validate_request(document_type, request)?;
        let expected = pin.map(|(version, package)| {
            (
                format!("{document_type} v{version}"),
                package,
                format!("sha256:{}", hex::encode(Sha256::digest(&body))),
            )
        });
        let (value, broken) = self
            .exchange(token, Route::Render, document_type, body)
            .await?;
        if let Some((version, package, request)) = expected {
            if value["documentVersion"] != version
                || value["packageDigest"] != package
                || value["requestDigest"] != request
            {
                return Err(broken);
            }
        }
        let document: RenderedDocument =
            serde_json::from_value(value).map_err(|_may_quote_document| broken.clone())?;
        let pdf = base64::engine::general_purpose::STANDARD
            .decode(&document.pdf_base64)
            .map_err(|_may_quote_pdf_byte| broken.clone())?;
        if !pdf.starts_with(b"%PDF-")
            || digest_hex(&document.pdf_digest) != Some(hex::encode(Sha256::digest(&pdf)).as_str())
            || digest_hex(&document.data_digest).is_none()
            || !bounded_version_and_warnings(
                document_type,
                &document.document_version,
                &document.warnings,
            )
        {
            return Err(broken);
        }
        Ok(document)
    }

    /// Render and seal once (PAdES) with a caller-acquired credential carrying
    /// the `document-generation:seal` scope. The route exists only on a deployment that
    /// configures seals; otherwise the answer is the `document-generation.not-found` problem.
    ///
    /// This is a single exchange and is never resent: a second seal of the
    /// same request is a second valid file with another signing time (and,
    /// at level B-T, another timestamp token), so the client cannot treat a
    /// repeat as harmless. After a timeout or broken exchange
    /// ([`DocumentGenerationClientError::is_outcome_unknown`]) the caller decides whether
    /// another file is wanted.
    ///
    /// Before returning, the client checks that every digest is labelled,
    /// `sha256:<hex>`, that the bytes hash to `signedFileDigest`, that they
    /// start as a PDF, that
    /// `documentDigest` equals the SHA-256 of a prefix of the file ending at
    /// one of its `%%EOF` markers (found by byte search, without parsing PDF),
    /// and that the seal facts are consistent with the level. It does not
    /// verify the signature, the certificate chain or the timestamp token;
    /// that is the relying party's validation.
    pub async fn seal(
        &self,
        token: &BearerToken,
        document_type: &str,
        request: &Value,
    ) -> Result<SealedDocument, DocumentGenerationClientError> {
        let body = Self::validate_request(document_type, request)?;
        let (value, broken) = self
            .exchange(token, Route::Seal, document_type, body)
            .await?;
        let wire: SealedWire =
            serde_json::from_value(value).map_err(|_may_quote_sealed_document| broken.clone())?;
        let pdf = base64::engine::general_purpose::STANDARD
            .decode(&wire.pdf_base64)
            .map_err(|_may_quote_sealed_pdf_byte| broken.clone())?;
        let level = match wire.seal.level.as_str() {
            "B-B" => SealLevel::BaselineB,
            "B-T" => SealLevel::BaselineT,
            _ => return Err(broken),
        };
        let timestamp_consistent = match (level, &wire.seal.timestamped_at) {
            (SealLevel::BaselineB, None) => true,
            (SealLevel::BaselineT, Some(time)) => {
                time.len() <= 64 && chrono::DateTime::parse_from_rfc3339(time).is_ok()
            }
            _ => false,
        };
        let document_hex = digest_hex(&wire.document_digest);
        if !pdf.starts_with(b"%PDF-")
            || wire.pdf_digest.is_some()
            || document_hex.is_none()
            || digest_hex(&wire.data_digest).is_none()
            || digest_hex(&wire.package_digest).is_none()
            || digest_hex(&wire.seal.certificate_digest).is_none()
            || digest_hex(&wire.signed_file_digest)
                != Some(hex::encode(Sha256::digest(&pdf)).as_str())
            || !document_hex.is_some_and(|hex| first_revision_matches(&pdf, hex))
            || !timestamp_consistent
            || wire.seal.id.is_empty()
            || wire.seal.id.len() > 256
            || !bounded_version_and_warnings(document_type, &wire.document_version, &wire.warnings)
        {
            return Err(broken);
        }
        Ok(SealedDocument {
            pdf,
            document_digest: wire.document_digest,
            signed_file_digest: wire.signed_file_digest,
            data_digest: wire.data_digest,
            document_version: wire.document_version,
            package_digest: wire.package_digest,
            warnings: wire.warnings,
            seal: SealFacts {
                id: wire.seal.id,
                level,
                certificate_digest: wire.seal.certificate_digest,
                timestamped_at: wire.seal.timestamped_at,
                test_only: wire.seal.test_only,
            },
        })
    }

    /// One POST, strict header, media type and problem validation. Returns the
    /// success body; every refusal is a typed error.
    async fn exchange(
        &self,
        token: &BearerToken,
        route: Route,
        document_type: &str,
        body: Vec<u8>,
    ) -> Result<Answer, DocumentGenerationClientError> {
        let url = self
            .base_url
            .join(&format!("v1/{}/{document_type}", route.segment()))
            .map_err(|_| error("invalid-request"))?;
        let request = self
            .http
            .post(url)
            .header(CONTENT_TYPE, "application/json")
            .body(body);
        self.send_json(token, route, request).await
    }

    /// Compare a pinned document type with what the service offers, without
    /// sending any user data. The render response still has to match the pins
    /// on each invocation.
    pub async fn check_document_type(
        &self,
        token: &BearerToken,
        document_type: &str,
        version: u32,
        locale: &str,
        package_digest: &str,
    ) -> Result<DocumentTypeFit, DocumentGenerationClientError> {
        let hash = digest_hex(package_digest).ok_or_else(|| error("invalid-request"))?;
        if document_type.is_empty()
            || document_type.len() > 64
            || !document_type
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || version == 0
            || locale.is_empty()
        {
            return Err(error("invalid-request"));
        }
        let url = self
            .base_url
            .join("v1/document-types")
            .map_err(|_invalid_service_url| error("invalid-request"))?;
        let (value, broken) = self
            .send_json(token, Route::Render, self.http.get(url))
            .await?;
        let docs = value["documentTypes"]
            .as_array()
            .ok_or_else(|| broken.clone())?;
        let bundle = value["bundleHash"].as_str().ok_or_else(|| broken.clone())?;
        if bundle.len() != 64
            || !bundle
                .bytes()
                .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
        {
            return Err(broken);
        }
        let mut found = false;
        let mut names = std::collections::BTreeSet::new();
        for doc in docs {
            let id = doc["id"].as_str().ok_or_else(|| broken.clone())?;
            let active = doc["version"].as_u64().ok_or_else(|| broken.clone())?;
            let labels = doc["labels"].as_array().ok_or_else(|| broken.clone())?;
            if !names.insert(id) || active == 0 || !labels.iter().all(Value::is_string) {
                return Err(broken);
            }
            if id == document_type
                && active == u64::from(version)
                && labels.iter().any(|label| label == locale)
            {
                found = true;
            }
        }
        Ok(if hash != bundle {
            DocumentTypeFit::OtherPackage {
                served: format!("sha256:{bundle}"),
            }
        } else if found {
            DocumentTypeFit::Active
        } else {
            DocumentTypeFit::NotOffered
        })
    }

    async fn send_json(
        &self,
        token: &BearerToken,
        route: Route,
        request: reqwest::RequestBuilder,
    ) -> Result<Answer, DocumentGenerationClientError> {
        let mut builder = request
            .header(AUTHORIZATION, token.authorization_header_value())
            .header(ACCEPT, "application/json");
        if let Some(trace) = &self.trace {
            let mut headers = reqwest::header::HeaderMap::new();
            trace.apply(&mut headers);
            builder = builder.headers(headers);
        }
        let response = builder
            .send()
            .await
            .map_err(|error| transport_error(send_failure_kind(&error)))?;
        // Read before the headers are judged. Something in front of the service
        // answers with a status of its own, and without a trace.
        let status = response.status();
        validate_response_headers(response.headers(), self.peer_policy).map_err(|failure| {
            match failure {
                ResponseHeaderError::DevelopmentPeer => error("development-peer"),
                _ => protocol(status),
            }
        })?;
        let trace = response_trace_id(response.headers())
            .map_err(|_untrusted_trace_header| protocol(status))?
            .to_owned();
        let mut content_types = response.headers().get_all(CONTENT_TYPE).iter();
        let content_type = content_types
            .next()
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| protocol(status))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if content_types.next().is_some()
            || content_type
                != if status.is_success() {
                    "application/json"
                } else {
                    "application/problem+json"
                }
        {
            return Err(protocol(status));
        }
        let broken = DocumentGenerationClientError {
            trace_id: Some(trace.as_str().to_owned()),
            ..protocol(status)
        };
        let limit = if status.is_success() {
            self.maximum_response_bytes
        } else {
            MAXIMUM_PROBLEM_BYTES
        };
        let bytes = read_bounded(response, limit)
            .await
            .map_err(|error| transport_error(read_failure_kind(&error)))?;
        let value = parse_json_strict(&bytes).map_err(|_may_quote_response| broken.clone())?;
        if !status.is_success() {
            let mut fields = value.as_object().cloned().ok_or_else(|| broken.clone())?;
            let pointers: Vec<String> = fields
                .remove("pointers")
                .map(serde_json::from_value)
                .transpose()
                .map_err(|_may_quote_pointer| broken.clone())?
                .unwrap_or_default();
            let problem: ProblemDocument = serde_json::from_value(Value::Object(fields))
                .map_err(|_may_quote_problem| broken.clone())?;
            let slug = match problem.code.as_str() {
                "acting-for.unsupported" => "forbidden",
                "call-context.invalid" => "invalid-argument",
                code => code
                    .strip_prefix("document-generation.")
                    .ok_or_else(|| broken.clone())?,
            };
            let expected_status = match slug {
                "unauthorized" => 401,
                "forbidden" => 403,
                "authentication-unavailable" => 503,
                "not-found" => 404,
                "body-too-large" => 413,
                "rate-limited" => 429,
                "compile-failed" | "strict-warnings" | "output-too-large" => 422,
                "render-timeout" => 504,
                "audit-failed" | "runtime-invalid" => 503,
                "signing-unavailable" | "seal-certificate-invalid" if route == Route::Seal => 503,
                "timestamp-failed" if route == Route::Seal => 502,
                "document-not-sealable" if route == Route::Seal => 400,
                "seal-client-not-allowed" if route == Route::Seal => 403,
                "internal" | "render-panicked" => 500,
                "invalid-argument"
                | "manifest-invalid"
                | "bundle-tampered"
                | "package-checksums-missing"
                | "unknown-document"
                | "labels-invalid"
                | "font-invalid"
                | "data-invalid"
                | "asset-invalid"
                | "issued-at-missing" => 400,
                _ => return Err(broken),
            };
            if problem.status != status.as_u16()
                || problem.status != expected_status
                || problem.title != slug
                || problem.type_uri != format!("https://render.registrystack.org/problems/{slug}")
                || problem.detail.is_empty()
                || problem.detail.len() > 2048
                || problem.trace_id != trace
                || pointers.len() > 32
                || pointers.iter().any(|pointer| {
                    pointer.len() > 1024 || (!pointer.is_empty() && !pointer.starts_with('/'))
                })
            {
                return Err(broken);
            }
            return Err(DocumentGenerationClientError {
                kind: "problem",
                outcome_unknown: false,
                transport_kind: None,
                status: Some(problem.status),
                code: Some(problem.code),
                trace_id: Some(trace.as_str().to_owned()),
            });
        }
        if status != StatusCode::OK {
            return Err(broken);
        }
        Ok((value, broken))
    }
}

/// The value, and the error for a value that does not fit the request.
type Answer = (Value, DocumentGenerationClientError);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Route {
    Render,
    Seal,
}
impl Route {
    fn segment(self) -> &'static str {
        match self {
            Self::Render => "render",
            Self::Seal => "seal",
        }
    }
}

/// The lowercase hex of a labelled digest, `sha256:` and 64 lowercase hex
/// digits; `None` for anything else.
fn digest_hex(text: &str) -> Option<&str> {
    text.strip_prefix("sha256:").filter(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn bounded_version_and_warnings(document_type: &str, version: &str, warnings: &[String]) -> bool {
    version
        .strip_prefix(&format!("{document_type} v"))
        .and_then(|number| number.parse::<u32>().ok())
        .is_some_and(|number| version == format!("{document_type} v{number}"))
        && warnings.len() <= 256
        && warnings.iter().all(|warning| warning.len() <= 2048)
}

/// Whether `document_hex`, a lowercase hex SHA-256, is that of a prefix of
/// `pdf` that ends at a `%%EOF` marker, optionally followed by its
/// end-of-line or the `\r` of a `\r\n`. Found by byte search; the PDF is not parsed, so a marker
/// inside a stream is a candidate too. A prefix equal to the whole file is
/// not a first revision.
///
/// One pass hashes the file once: at each candidate end, the running hash
/// is cloned and finished, so the work is linear in the file's length,
/// which the response limit bounds, however many markers it holds.
fn first_revision_matches(pdf: &[u8], document_hex: &str) -> bool {
    const MARKER: &[u8] = b"%%EOF";
    let Ok(expected) = hex::decode(document_hex) else {
        return false;
    };
    let mut running = Sha256::new();
    let mut hashed = 0;
    for (start, window) in pdf.windows(MARKER.len()).enumerate() {
        if window != MARKER {
            continue;
        }
        let marker_end = start + MARKER.len();
        let eol = match pdf[marker_end..] {
            [b'\r', b'\n', ..] => 2,
            [b'\r' | b'\n', ..] => 1,
            _ => 0,
        };
        // Every end through the end-of-line: a first revision that ends
        // `%%EOF\r` is followed by the `\n` the update starts with.
        for end in marker_end..=marker_end + eol {
            if end >= pdf.len() {
                break;
            }
            running.update(&pdf[hashed..end]);
            hashed = end;
            if running.clone().finalize().as_slice() == expected.as_slice() {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod peer_posture_tests {
    use super::*;
    use axum::http::header::{HeaderMap, HeaderValue};
    use axum::{routing::any, Router};

    #[tokio::test]
    async fn response_posture_follows_the_peer_policy() {
        for posture in [None, Some("production"), Some("development")] {
            let mut headers = HeaderMap::new();
            headers.insert("content-type", HeaderValue::from_static("application/json"));
            headers.insert(
                "traceparent",
                HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            );
            if let Some(posture) = posture {
                headers.insert("registry-posture", HeaderValue::from_static(posture));
            }
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url =
                url::Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
            let server = tokio::spawn(async move {
                let router = Router::new().fallback(any(move || async move { (headers, r#"{}"#) }));
                axum::serve(listener, router).await.unwrap();
            });
            for policy in [
                PeerPolicy::RefuseDevelopmentPeer,
                PeerPolicy::AcceptDevelopmentPeer,
            ] {
                let client = DocumentGenerationClient::new(
                    DocumentGenerationClientConfig::new(url.as_str()),
                    policy,
                )
                .unwrap();
                let response = client
                    .exchange(
                        &BearerToken::new("fixture").unwrap(),
                        Route::Render,
                        "fixture",
                        b"{}".to_vec(),
                    )
                    .await;
                if posture == Some("development") && policy == PeerPolicy::RefuseDevelopmentPeer {
                    let DocumentGenerationClientError { kind, .. } = response.unwrap_err();
                    assert_eq!(kind, "development-peer");
                } else {
                    response.expect("peer response accepted");
                }
            }
            server.abort();
        }
    }
}

// SPDX-License-Identifier: Apache-2.0
//! Wire types shared by the stateless query and the native providers.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tower_lsp_server::ls_types::Range;

pub const PROTOCOL: &str = "registry-authoring/v1";
pub const BUILD: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Operation {
    Definition,
    References,
    Completion,
    Hover,
    Symbols,
    Diagnostics,
    Impact,
    Access,
    Schema,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Status {
    Complete,
    Partial,
    Ambiguous,
    Stale,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Basis {
    Saved,
    Editing,
    Review,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Role {
    Source,
    Asset,
    Absent,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct File {
    pub path: String,
    pub role: Role,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub content_base64: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub sha256: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub version: Option<u64>,
}

impl File {
    pub fn source(path: String, text: &str, version: u64) -> Self {
        Self {
            path,
            role: Role::Source,
            content_base64: Some(STANDARD.encode(text)),
            sha256: Some(hex_digest(&Sha256::digest(text.as_bytes()))),
            version: Some(version),
        }
    }

    pub fn text(&self) -> Result<String, Failure> {
        if self.role != Role::Source {
            return Err(Failure::Unavailable);
        }
        let data = self.content_base64.as_ref().ok_or(Failure::Invalid)?;
        let bytes = STANDARD
            .decode(data)
            .map_err(|_invalid_source_encoding| Failure::Invalid)?;
        String::from_utf8(bytes).map_err(|_private_source_bytes| Failure::Invalid)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Snapshot {
    pub selection: String,
    pub basis: Basis,
    pub files: Vec<File>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Identity {
    pub project: String,
    pub product: String,
    pub instance: Option<String>,
    pub service: Option<String>,
    pub module: Option<String>,
    pub container: Option<String>,
    pub kind: String,
    pub key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Cursor {
    pub file: String,
    pub line: u32,
    pub character: u32,
    pub version: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Request {
    pub protocol: String,
    pub scope: String,
    pub operation: Operation,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub expected_revision: Option<String>,
    #[serde(default)]
    pub required_capabilities: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub position: Option<Cursor>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub target: Option<Identity>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SnapshotQuery {
    pub request: Request,
    pub snapshot: Snapshot,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Location {
    pub file: String,
    pub range: Range,
    pub provider: String,
    pub relationship: String,
    pub target: Identity,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Completion {
    pub label: String,
    pub insert_text: String,
    pub range: Range,
    pub provider: String,
    pub target: Option<Identity>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Diagnostic {
    pub code: Option<String>,
    pub provider: String,
    pub file: String,
    pub range: Range,
    pub recovery: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Coverage {
    pub status: Status,
    pub relationships: Vec<String>,
    pub reasons: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Response {
    pub protocol: String,
    pub build: String,
    pub scope: String,
    pub basis: Basis,
    pub revision: String,
    pub operation: Operation,
    pub position: Option<Cursor>,
    pub target: Option<Identity>,
    pub coverage: Coverage,
    pub locations: Vec<Location>,
    pub completions: Vec<Completion>,
    pub diagnostics: Vec<Diagnostic>,
    pub enabled: Vec<String>,
    pub facts: Vec<serde_json::Value>,
}

impl Response {
    pub fn new(request: &Request, basis: Basis, revision: String) -> Self {
        Self {
            protocol: PROTOCOL.to_string(),
            build: BUILD.to_string(),
            scope: request.scope.clone(),
            basis,
            revision,
            operation: request.operation,
            position: request.position.clone(),
            target: None,
            coverage: Coverage {
                status: Status::Complete,
                relationships: vec![],
                reasons: vec![],
            },
            locations: vec![],
            completions: vec![],
            diagnostics: vec![],
            enabled: vec![],
            facts: vec![],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Invalid,
    Unavailable,
    Limit,
    Stale,
    Incompatible,
}

pub(super) fn hex_digest(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

// An optional request member is either absent or has its declared type. In particular,
// an explicit null cannot select a different operation or turn a source into an asset.
fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

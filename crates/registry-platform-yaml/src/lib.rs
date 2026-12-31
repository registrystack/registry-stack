// SPDX-License-Identifier: Apache-2.0
//! The shared Registry Stack configuration reader.
//!
//! Every Registry Stack file a person or an agent writes is read here: one
//! YAML subset, one value table, one envelope check, and typed decoding with
//! diagnostics that carry a stable code, a path, a line and column, a
//! message, and the action that fixes it. A diagnostic never repeats a value
//! from the file (CFG-SEC-3).
//!
//! # Reading a file
//!
//! ```
//! use registry_platform_yaml::{ApiVersion, EnvelopeRule, Expect, FormatSpec, Reader};
//! use serde::Deserialize;
//!
//! const FORMAT: FormatSpec = FormatSpec {
//!     kind: "ExampleRuntime",
//!     envelope: EnvelopeRule::ApiVersionKind {
//!         api_versions: &[ApiVersion::current("example.registrystack.org/v1")],
//!         retired_api_versions: &[],
//!     },
//!     removed_keys: &[],
//! };
//!
//! #[derive(Debug, Deserialize)]
//! #[serde(rename_all = "camelCase")]
//! struct Runtime {
//!     listen_port: u16,
//! }
//!
//! let text = "apiVersion: example.registrystack.org/v1\nkind: ExampleRuntime\nlistenPort: 8080\n";
//! let decoded = Reader::new("runtime.yaml")
//!     .decode::<Runtime>(text.as_bytes(), &Expect::one(&FORMAT))
//!     .unwrap();
//! assert_eq!(decoded.value.listen_port, 8080);
//!
//! let typo = "apiVersion: example.registrystack.org/v1\nkind: ExampleRuntime\nlistenPrt: 8080\n";
//! let report = Reader::new("runtime.yaml")
//!     .decode::<Runtime>(typo.as_bytes(), &Expect::one(&FORMAT))
//!     .unwrap_err();
//! let codes: Vec<&str> = report.diagnostics().iter().map(|d| d.code.as_str()).collect();
//! assert_eq!(codes, ["config.missing-key", "config.unknown-key"]);
//! ```
//!
//! The envelope members `apiVersion` and `kind` are checked by the reader
//! and need not be fields of the decoded type; a type that declares them
//! receives them.
//!
//! # Decoding rules
//!
//! The decoder is a serde `Deserializer` over the checked tree. It differs
//! from a general-purpose one on purpose:
//!
//! - every struct refuses unknown keys, whatever its serde attributes say
//!   (except through serde's `flatten`, below), and every unknown key the
//!   decoder reaches is reported, not only the first;
//! - every other error is placed at the node it concerns and reported too: the
//!   decoder reads the document again without the refused node until nothing
//!   more is found (CFG-DIAG-5). A `Deserialize` implementation therefore runs
//!   more than once on a refused document, and a refused required member is
//!   read as a plain stand-in, so an implementation must have no side effect
//!   that a second read repeats;
//! - null is refused everywhere except inside [`DataLiteral`] or an explicit
//!   [`ForeignValue`] subtree (CFG-EMPTY-1, CFG-EMBED-2);
//!   an optional member is written by leaving the key out;
//! - an integer, a boolean, or a number is written as one, never as quoted
//!   text, and a value a hook substituted is always text (CFG-VAL-1);
//! - a message a type's own `Deserialize` code writes is never passed
//!   through: the reader writes its own sentence from the node. A type that
//!   checks its input returns an [`Invalid`], which names what was expected
//!   and how to fix it without repeating the value.
//!
//! # Shared blocks
//!
//! A platform shared block, such as [`ProjectIdentity`], may place its
//! members beside the host's own (CFG-SCHEMA-8). Mark the field with a
//! deserialize rename that starts with [`SHARED_BLOCK_PREFIX`]:
//!
//! ```
//! use registry_platform_yaml::ProjectIdentity;
//! use serde::Deserialize;
//!
//! #[derive(Deserialize)]
//! #[serde(rename_all = "camelCase")]
//! struct Package {
//!     #[serde(rename(deserialize = "registry-platform-yaml/shared-block/project"))]
//!     project: ProjectIdentity,
//!     title: String,
//! }
//! ```
//!
//! The block's members then keep their positions, and an unknown key beside
//! them names every accepted key of the host and the block. serde's
//! `#[serde(flatten)]` still decodes, but serde places errors inside the
//! block at the host mapping, reports only its first unknown key, and
//! reports none unless the host denies unknown fields; use the marker in new
//! code. For a schema, add
//! `#[cfg_attr(feature = "schema", schemars(flatten))]` to the same field.
//!
//! # Unions
//!
//! [`tagged_union!`] decodes an internally tagged enum (a `type` member, or
//! another named tag, chooses the variant) with positions kept inside the
//! variant. An externally tagged enum (a single key names the variant)
//! needs no macro: derive `Deserialize` as usual. In both, every variant is
//! a struct variant, `Variant {}` when it has no members. [`shape_union!`]
//! decodes an enum whose variants differ by node kind. Do not use serde's
//! `#[serde(tag = "...")]` or `#[serde(untagged)]`: they buffer the mapping
//! without positions.

mod check_acceptances;
mod circular;
mod de;
mod diagnostic;
mod document;
mod envelope;
mod id_keyed;
mod integrity;
mod messages;
mod node;
mod scalar;
mod secret;
mod structure;
mod types;
mod union;
mod xml;

#[cfg(feature = "schema")]
pub use check_acceptances::check_acceptances_schema;
pub use check_acceptances::{
    check_scope_path, read_check_acceptances, CheckAcceptance, CheckAcceptances, CheckScope,
    CHECK_ACCEPTANCES_API_VERSION, CHECK_ACCEPTANCES_FILE, CHECK_ACCEPTANCES_FORMAT,
    CHECK_ACCEPTANCES_KIND, CHECK_ACCEPTANCES_SCHEMA_ID,
};
pub use circular::circular_reference;
pub use de::{gated_site, GatedSite, Invalid, DEVELOPMENT_ONLY, SHARED_BLOCK_PREFIX};
pub use diagnostic::{Diagnostic, Related, Report, Severity, Source};
pub use document::{
    decode_document, read_document, Decoded, Document, Reader, MAXIMUM_DIAGNOSTICS_PER_FILE,
    MAXIMUM_DOCUMENT_BYTES,
};
pub use envelope::{
    ApiVersion, Envelope, EnvelopeRule, Expect, FormatSpec, RemovedKey, RetiredApiVersion,
    VersionStatus,
};
pub use id_keyed::{id_keyed, id_keyed_by_local_id, id_keyed_or_list, serialize_id_keyed};
#[cfg(feature = "schema")]
pub use id_keyed::{id_keyed_or_list_schema, id_keyed_schema, id_keyed_schema_bounded};
pub use integrity::{
    duplicate_display_text_diagnostics, duplicate_display_text_location_diagnostics,
    local_id_collision_diagnostics, AuthoredDisplayText, AuthoredDisplayTextLocation, AuthoredId,
};
pub use messages::{CodeInfo, CODES};
pub use node::{escape_pointer_segment, Entry, Node, NodeValue, Position, ScalarStyle, Span, Text};
pub use secret::{SecretProvider, SecretReference, SECRET_REFERENCE_PATTERN};
pub use structure::{Refusal, ScalarHook, ScalarSite, MAXIMUM_DEPTH};
pub use types::{
    display_text, display_text_comparison_key, duplicate_display_text_pairs,
    lookalike_local_id_pairs, optional_display_text, valid_language_tag, BoundedU32, BoundedU64,
    DataLiteral, Digest, DisplayText, ExternalId, ForeignValue, Identified, LocalId, LocalizedText,
    LocalizedTextError, ProjectIdentity, UniqueIdList, UniqueList, Url, MAXIMUM_EXTERNAL_ID_CHARS,
    MAXIMUM_URL_CHARS,
};
#[doc(hidden)]
pub use union::__private;
pub use xml::first_xml_element_deeper_than;

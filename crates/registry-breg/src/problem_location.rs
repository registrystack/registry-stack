// SPDX-License-Identifier: Apache-2.0

//! The closed locations a record or query refusal may name in `fieldPath`.
//!
//! A location is a fixed envelope member (`/data`, `/ids`, `/items/3`,
//! `/items/3/patch/0/path`, `/0/path` in a JSON Patch document, `/selector` or
//! `/values` in a lookup body, `/status` or `/reason` in a statistical release
//! body, `/projection` or `/selector` in an external source-change body,
//! `/type`, `/eventId`, `/requestId`, `/resultId`, or `/completedAt` in a
//! review completion body, or `/submissionVersion`, `/effectDigest`, or
//! `/reason` in a Proposal Apply body), a compiled
//! API name the caller's grant already admits (`/data/householdCode`), or a
//! fixed query parameter or header name. A caller-supplied name that is
//! unknown or withheld is never echoed: the location stops at its container,
//! so an unknown and a withheld name produce the same problem. Every pointer
//! is built here, escaped as one RFC 6901 segment, and bounded by the problem
//! schema's 256-character limit.

use std::fmt::Write as _;

/// The problem schema's bound on `fieldPath`.
pub const MAX_FIELD_PATH_CHARS: usize = 256;

/// The fixed query parameter names a `query.invalid` refusal may name.
pub use crate::query::QUERY_PARAMETERS;

/// Fixed query locations on the separate statistical dataset surface.
/// `dimension` stands for a cell selection on a dimension the dataset does not
/// declare, whose caller-supplied name is not echoed.
pub const STATISTICS_QUERY_PARAMETERS: &[&str] = &[
    "from",
    "to",
    "status",
    "table",
    "measure",
    "dimension",
    "definitionDigest",
];

/// The prefix of a statistical cell selection on one declared dimension,
/// `dimension.{field}`.
pub const STATISTICS_DIMENSION_PARAMETER_PREFIX: &str = "dimension.";

/// Whether `path` is `dimension.{field}` for a field id of the compiled id
/// grammar. Only a dimension the dataset declares is ever named.
#[must_use]
pub fn is_statistics_dimension_parameter(path: &str) -> bool {
    path.strip_prefix(STATISTICS_DIMENSION_PARAMETER_PREFIX)
        .is_some_and(|field| {
            field.len() <= 64
                && field
                    .bytes()
                    .next()
                    .is_some_and(|byte| byte.is_ascii_lowercase())
                && field.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'-' | b'_')
                })
        })
}

/// Fixed query locations on the Proposal collection surface.
pub const PROPOSAL_LIST_QUERY_PARAMETERS: &[&str] = &[
    "id",
    "include",
    "action",
    "owner",
    "state",
    "turn",
    "pendingManualApplication",
    "target",
    "cursor",
];

/// Fixed query locations unique to the ingestion-run collection surface.
pub const INGESTION_LIST_QUERY_PARAMETERS: &[&str] = &["inputDigest"];

/// Fixed query locations unique to the GIS adapter surface.
pub const GIS_QUERY_PARAMETERS: &[&str] = &["f"];

/// The fixed container used when an unrecognized query name cannot be echoed.
pub const QUERY_CONTAINER: &str = "query";

/// The header a `request.invalid` refusal names when it is missing or
/// malformed.
pub const IDEMPOTENCY_KEY_HEADER: &str = "Idempotency-Key";

/// The header a batch `request.invalid` refusal names when a caller sends it:
/// each batch item carries its own `ifMatch` instead.
pub const IF_MATCH_HEADER: &str = "If-Match";

/// The header a `request.invalid` refusal names when the request media type is
/// missing or not the single expected value.
pub const CONTENT_TYPE_HEADER: &str = "Content-Type";

/// One member of a JSON Patch operation object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PatchMember {
    Op,
    Path,
    Value,
}

impl PatchMember {
    const fn name(self) -> &'static str {
        match self {
            Self::Op => "op",
            Self::Path => "path",
            Self::Value => "value",
        }
    }
}

/// One fixed member of a batch item object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BatchItemMember {
    Operation,
    RecordId,
    IfMatch,
    Data,
    Patch,
}

impl BatchItemMember {
    const fn name(self) -> &'static str {
        match self {
            Self::Operation => "operation",
            Self::RecordId => "recordId",
            Self::IfMatch => "ifMatch",
            Self::Data => "data",
            Self::Patch => "patch",
        }
    }
}

/// One fixed member of a Proposal Apply body.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProposalApplyMember {
    SubmissionVersion,
    EffectDigest,
    Reason,
}

impl ProposalApplyMember {
    /// Fixed wire members of a Proposal Apply body, in validation order.
    pub const ALL: [Self; 3] = [Self::SubmissionVersion, Self::EffectDigest, Self::Reason];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SubmissionVersion => "submissionVersion",
            Self::EffectDigest => "effectDigest",
            Self::Reason => "reason",
        }
    }

    const fn pointer(self) -> &'static str {
        match self {
            Self::SubmissionVersion => "/submissionVersion",
            Self::EffectDigest => "/effectDigest",
            Self::Reason => "/reason",
        }
    }
}

/// One fixed member of a review completion body.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReviewCompletionMember {
    Type,
    EventId,
    RequestId,
    ResultId,
    CompletedAt,
}

impl ReviewCompletionMember {
    /// Fixed wire members of `ReviewCompletion`, in protocol declaration order.
    pub const ALL: [Self; 5] = [
        Self::Type,
        Self::EventId,
        Self::RequestId,
        Self::ResultId,
        Self::CompletedAt,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Type => "type",
            Self::EventId => "eventId",
            Self::RequestId => "requestId",
            Self::ResultId => "resultId",
            Self::CompletedAt => "completedAt",
        }
    }

    #[must_use]
    pub fn from_wire_name(name: &str) -> Option<Self> {
        match name {
            "type" => Some(Self::Type),
            "eventId" => Some(Self::EventId),
            "requestId" => Some(Self::RequestId),
            "resultId" => Some(Self::ResultId),
            "completedAt" => Some(Self::CompletedAt),
            _ => None,
        }
    }

    const fn pointer(self) -> &'static str {
        match self {
            Self::Type => "/type",
            Self::EventId => "/eventId",
            Self::RequestId => "/requestId",
            Self::ResultId => "/resultId",
            Self::CompletedAt => "/completedAt",
        }
    }
}

/// Fixed members of the ingestion run and chunk request envelopes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum IngestionMember {
    Operation,
    ProfileId,
    PackageRevision,
    SchemaFingerprint,
    InputDigest,
    InputLength,
    ItemCount,
    ChunkCount,
    ChunkAlgorithmVersion,
    ChunkIndex,
    Items,
    Digest,
    PrefixDigest,
}

impl IngestionMember {
    pub(crate) const RUN: [Self; 9] = [
        Self::Operation,
        Self::ProfileId,
        Self::PackageRevision,
        Self::SchemaFingerprint,
        Self::InputDigest,
        Self::InputLength,
        Self::ItemCount,
        Self::ChunkCount,
        Self::ChunkAlgorithmVersion,
    ];
    pub(crate) const CHUNK: [Self; 4] = [
        Self::ChunkIndex,
        Self::Items,
        Self::Digest,
        Self::PrefixDigest,
    ];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Operation => "operation",
            Self::ProfileId => "profileId",
            Self::PackageRevision => "packageRevision",
            Self::SchemaFingerprint => "schemaFingerprint",
            Self::InputDigest => "inputDigest",
            Self::InputLength => "inputLength",
            Self::ItemCount => "itemCount",
            Self::ChunkCount => "chunkCount",
            Self::ChunkAlgorithmVersion => "chunkAlgorithmVersion",
            Self::ChunkIndex => "chunkIndex",
            Self::Items => "items",
            Self::Digest => "digest",
            Self::PrefixDigest => "prefixDigest",
        }
    }

    #[cfg(feature = "runtime")]
    pub(crate) fn location(self) -> RequestLocation {
        RequestLocation {
            pointer: format!("/{}", self.name()),
            scope: Scope::Batch,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Scope {
    /// Relative to a create body or a batch create item: `/data...`.
    Record,
    /// Relative to a JSON Patch document: `/<index>...`.
    Patch,
    /// Relative to a batch body: `/ids`, `/items...` or `/changeContext`.
    Batch,
    /// Relative to an Action or Proposal body: `/input...` and fixed Proposal
    /// command members.
    Input,
    /// Relative to a lookup body: `/selector` or `/values`.
    Lookup,
    /// Relative to a statistical release or withdrawal body: `/status` or `/reason`.
    Statistics,
    /// Relative to an external source-change body: `/projection` or `/selector`.
    ExternalSourceChange,
    /// Relative to a review completion body: `/type`, `/eventId`, `/requestId`,
    /// `/resultId`, or `/completedAt`.
    ReviewCompletion,
}

/// A validated location inside a record write body.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestLocation {
    pointer: String,
    scope: Scope,
}

impl RequestLocation {
    /// Only fixed task context members can extend the pointer. Policy details
    /// and selected field indices stop at their respective containers.
    #[cfg(feature = "runtime")]
    pub(crate) fn task_context_members(parent: Option<&Self>) -> &'static [&'static str] {
        match parent.map_or("", Self::as_str) {
            "" => &[
                "expected",
                "requestId",
                "taskId",
                "taskRevision",
                "policy",
                "purpose",
                "fields",
            ],
            "/expected" => &["actionId", "subject", "contract"],
            "/expected/subject" => &["source", "subjectType", "id", "version", "digest"],
            "/expected/contract" => &["id", "revision", "schemaDigest"],
            _ => &[],
        }
    }

    #[cfg(feature = "runtime")]
    pub(crate) fn task_context_member(parent: Option<&Self>, key: &str) -> Option<Self> {
        let name = Self::task_context_members(parent)
            .iter()
            .find(|&&name| name == key)?;
        Some(Self {
            pointer: format!("{}/{name}", parent.map_or("", Self::as_str)),
            scope: Scope::Input,
        })
    }

    /// Fixed members of the Proposal ask-answer command. No submitted value is echoed.
    pub fn proposal_answer_text() -> Self {
        Self {
            pointer: "/text".into(),
            scope: Scope::Input,
        }
    }
    /// The text of a Proposal message. No submitted value is echoed.
    pub fn proposal_message_text() -> Self {
        Self {
            pointer: "/text".into(),
            scope: Scope::Input,
        }
    }
    /// The message a mark-read names. No submitted value is echoed.
    pub fn proposal_message_through() -> Self {
        Self {
            pointer: "/through".into(),
            scope: Scope::Input,
        }
    }
    pub fn proposal_answer_additions() -> Self {
        Self {
            pointer: "/additions".into(),
            scope: Scope::Input,
        }
    }

    pub fn proposal_answer_form_entries() -> Self {
        Self {
            pointer: "/formEntries".into(),
            scope: Scope::Input,
        }
    }

    /// The `data` member of a create body.
    #[must_use]
    pub fn data() -> Self {
        Self {
            pointer: "/data".to_owned(),
            scope: Scope::Record,
        }
    }

    /// One admitted field of a create body. The caller passes only an API
    /// name the grant admits; an over-long name falls back to `/data`.
    #[must_use]
    pub fn data_field(api_name: &str) -> Self {
        let pointer = format!("/data/{}", escape_segment(api_name));
        if pointer.chars().count() > MAX_FIELD_PATH_CHARS {
            return Self::data();
        }
        Self {
            pointer,
            scope: Scope::Record,
        }
    }

    /// One operation of a JSON Patch document, optionally one of its members.
    #[must_use]
    pub fn patch_operation(index: usize, member: Option<PatchMember>) -> Self {
        let mut pointer = format!("/{index}");
        if let Some(member) = member {
            let _ = write!(pointer, "/{}", member.name());
        }
        Self {
            pointer,
            scope: Scope::Patch,
        }
    }

    /// The `input` member of an Action or Proposal body.
    #[must_use]
    pub fn input() -> Self {
        Self {
            pointer: "/input".to_owned(),
            scope: Scope::Input,
        }
    }

    /// One declared input of an Action or Proposal body. The caller passes
    /// only a compiled input API name; an over-long name falls back to
    /// `/input`.
    #[must_use]
    pub fn action_input(api_name: &str) -> Self {
        let pointer = format!("/input/{}", escape_segment(api_name));
        if pointer.chars().count() > MAX_FIELD_PATH_CHARS {
            return Self::input();
        }
        Self {
            pointer,
            scope: Scope::Input,
        }
    }

    /// The `selector` member of a lookup body.
    #[must_use]
    pub fn lookup_selector() -> Self {
        Self {
            pointer: "/selector".to_owned(),
            scope: Scope::Lookup,
        }
    }

    /// The `values` member of a lookup body.
    #[must_use]
    pub fn lookup_values() -> Self {
        Self {
            pointer: "/values".to_owned(),
            scope: Scope::Lookup,
        }
    }

    /// The `status` member of a statistical release dry-run or publish body.
    #[must_use]
    pub fn statistics_release_status() -> Self {
        Self {
            pointer: "/status".to_owned(),
            scope: Scope::Statistics,
        }
    }

    /// The `reason` member of a statistical release withdrawal body.
    #[must_use]
    pub fn statistics_withdrawal_reason() -> Self {
        Self {
            pointer: "/reason".to_owned(),
            scope: Scope::Statistics,
        }
    }

    /// The `projection` member of an external source-change body.
    #[must_use]
    pub fn external_source_change_projection() -> Self {
        Self {
            pointer: "/projection".to_owned(),
            scope: Scope::ExternalSourceChange,
        }
    }

    /// The `selector` member of an external source-change body.
    #[must_use]
    pub fn external_source_change_selector() -> Self {
        Self {
            pointer: "/selector".to_owned(),
            scope: Scope::ExternalSourceChange,
        }
    }

    /// One fixed member of a Proposal Apply body.
    #[must_use]
    pub fn proposal_apply(member: ProposalApplyMember) -> Self {
        Self {
            pointer: member.pointer().to_owned(),
            scope: Scope::Input,
        }
    }

    /// One fixed member of a review completion body.
    #[must_use]
    pub fn review_completion(member: ReviewCompletionMember) -> Self {
        Self {
            pointer: member.pointer().to_owned(),
            scope: Scope::ReviewCompletion,
        }
    }

    /// The `ids` member of a batch get body.
    #[must_use]
    pub fn batch_ids() -> Self {
        Self {
            pointer: "/ids".to_owned(),
            scope: Scope::Batch,
        }
    }

    /// The `items` member of a batch body.
    #[must_use]
    pub fn batch_items() -> Self {
        Self {
            pointer: "/items".to_owned(),
            scope: Scope::Batch,
        }
    }

    /// The `changeContext` member of a batch body.
    #[must_use]
    pub fn batch_change_context() -> Self {
        Self {
            pointer: "/changeContext".to_owned(),
            scope: Scope::Batch,
        }
    }

    /// One batch item, optionally one of its fixed members.
    #[must_use]
    pub fn batch_item(index: usize, member: Option<BatchItemMember>) -> Self {
        let mut pointer = format!("/items/{index}");
        if let Some(member) = member {
            let _ = write!(pointer, "/{}", member.name());
        }
        Self {
            pointer,
            scope: Scope::Batch,
        }
    }

    /// Place a create-body or patch-document location inside batch item
    /// `index`. A batch-level location is already absolute and is kept.
    #[must_use]
    pub fn in_batch_item(self, index: usize) -> Self {
        let pointer = match self.scope {
            Scope::Record => format!("/items/{index}{}", self.pointer),
            Scope::Patch => format!("/items/{index}/patch{}", self.pointer),
            Scope::Batch
            | Scope::Input
            | Scope::Lookup
            | Scope::Statistics
            | Scope::ExternalSourceChange
            | Scope::ReviewCompletion => return self,
        };
        if pointer.chars().count() > MAX_FIELD_PATH_CHARS {
            return Self::batch_item(index, None);
        }
        Self {
            pointer,
            scope: Scope::Batch,
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.pointer
    }
}

fn escape_segment(value: &str) -> String {
    value.replace('~', "~0").replace('/', "~1")
}

/// Whether `path` is one of the closed record request locations above.
#[must_use]
pub fn is_record_request_location(path: &str) -> bool {
    if path.chars().count() > MAX_FIELD_PATH_CHARS {
        return false;
    }
    if matches!(
        path,
        "/ids" | "/items" | "/changeContext" | "/selector" | "/values"
    ) {
        return true;
    }
    if path.strip_prefix('/').is_some_and(|name| {
        IngestionMember::RUN
            .into_iter()
            .chain(IngestionMember::CHUNK)
            .any(|member| member.name() == name)
    }) {
        return true;
    }
    let segments = match path.strip_prefix('/') {
        Some(rest) => rest.split('/').collect::<Vec<_>>(),
        None => return false,
    };
    match segments.as_slice() {
        ["items", index, rest @ ..] if valid_index(index) => match rest {
            [] => true,
            ["operation" | "recordId" | "ifMatch" | "patch"] => true,
            ["patch", operation, member @ ..] => valid_patch_operation(operation, member),
            data => valid_record_data(data),
        },
        [operation, member @ ..] if valid_index(operation) => {
            valid_patch_operation(operation, member)
        }
        data => valid_record_data(data),
    }
}

/// Whether `path` names a fixed query parameter.
#[must_use]
pub fn is_query_parameter_location(path: &str) -> bool {
    QUERY_PARAMETERS.contains(&path)
        || STATISTICS_QUERY_PARAMETERS.contains(&path)
        || is_statistics_dimension_parameter(path)
        || PROPOSAL_LIST_QUERY_PARAMETERS.contains(&path)
        || INGESTION_LIST_QUERY_PARAMETERS.contains(&path)
        || GIS_QUERY_PARAMETERS.contains(&path)
        || path == QUERY_CONTAINER
}

fn valid_record_data(segments: &[&str]) -> bool {
    match segments {
        ["data"] => true,
        ["data", name] => valid_api_name_segment(name),
        _ => false,
    }
}

fn valid_patch_operation(index: &str, member: &[&str]) -> bool {
    valid_index(index) && matches!(member, [] | ["op" | "path" | "value"])
}

fn valid_index(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 5
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'))
}

fn valid_api_name_segment(value: &str) -> bool {
    crate::logical_names::valid_api_name(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locations_render_bounded_escaped_pointers() {
        assert_eq!(RequestLocation::data().as_str(), "/data");
        assert_eq!(
            RequestLocation::data_field("householdCode").as_str(),
            "/data/householdCode"
        );
        assert_eq!(
            RequestLocation::data_field("a/b~c").as_str(),
            "/data/a~1b~0c"
        );
        assert_eq!(
            RequestLocation::data_field(&"x".repeat(300)).as_str(),
            "/data"
        );
        assert_eq!(
            RequestLocation::patch_operation(0, Some(PatchMember::Path)).as_str(),
            "/0/path"
        );
        assert_eq!(
            RequestLocation::patch_operation(2, Some(PatchMember::Value))
                .in_batch_item(3)
                .as_str(),
            "/items/3/patch/2/value"
        );
        assert_eq!(
            RequestLocation::data_field("householdCode")
                .in_batch_item(1)
                .as_str(),
            "/items/1/data/householdCode"
        );
        assert_eq!(
            RequestLocation::action_input("licenceNumber").as_str(),
            "/input/licenceNumber"
        );
        assert_eq!(
            RequestLocation::action_input(&"x".repeat(300)).as_str(),
            "/input"
        );
        assert_eq!(
            RequestLocation::batch_item(4, Some(BatchItemMember::IfMatch))
                .in_batch_item(9)
                .as_str(),
            "/items/4/ifMatch"
        );
        assert_eq!(RequestLocation::batch_ids().as_str(), "/ids");
        assert_eq!(RequestLocation::lookup_selector().as_str(), "/selector");
        assert_eq!(RequestLocation::lookup_values().as_str(), "/values");
        assert_eq!(
            RequestLocation::external_source_change_projection().as_str(),
            "/projection"
        );
        assert_eq!(
            RequestLocation::external_source_change_selector().as_str(),
            "/selector"
        );
        for (member, wire_name, pointer) in [
            (ReviewCompletionMember::Type, "type", "/type"),
            (ReviewCompletionMember::EventId, "eventId", "/eventId"),
            (ReviewCompletionMember::RequestId, "requestId", "/requestId"),
            (ReviewCompletionMember::ResultId, "resultId", "/resultId"),
            (
                ReviewCompletionMember::CompletedAt,
                "completedAt",
                "/completedAt",
            ),
        ] {
            assert_eq!(member.name(), wire_name);
            assert_eq!(
                ReviewCompletionMember::from_wire_name(wire_name),
                Some(member)
            );
            assert_eq!(RequestLocation::review_completion(member).as_str(), pointer);
        }
        assert_eq!(
            ReviewCompletionMember::from_wire_name("unknownMemberCanary"),
            None
        );
        assert_eq!(
            RequestLocation::review_completion(ReviewCompletionMember::EventId)
                .in_batch_item(0)
                .as_str(),
            "/eventId"
        );
        for (member, wire_name, pointer) in [
            (
                ProposalApplyMember::SubmissionVersion,
                "submissionVersion",
                "/submissionVersion",
            ),
            (
                ProposalApplyMember::EffectDigest,
                "effectDigest",
                "/effectDigest",
            ),
            (ProposalApplyMember::Reason, "reason", "/reason"),
        ] {
            assert_eq!(member.name(), wire_name);
            assert_eq!(RequestLocation::proposal_apply(member).as_str(), pointer);
        }
        assert_eq!(
            ProposalApplyMember::ALL,
            [
                ProposalApplyMember::SubmissionVersion,
                ProposalApplyMember::EffectDigest,
                ProposalApplyMember::Reason,
            ]
        );
        assert_eq!(
            RequestLocation::proposal_apply(ProposalApplyMember::SubmissionVersion)
                .in_batch_item(0)
                .as_str(),
            "/submissionVersion"
        );
        assert_eq!(CONTENT_TYPE_HEADER, "Content-Type");
    }

    #[test]
    fn review_completion_members_match_protocol_wire_names() {
        let wire = serde_json::to_value(registry_review_protocol::ReviewCompletion {
            event_type: registry_review_protocol::ReviewCompletionType::ReviewCompleted,
            event_id: uuid::Uuid::nil(),
            request_id: uuid::Uuid::nil(),
            result_id: uuid::Uuid::nil(),
            completed_at: chrono::DateTime::UNIX_EPOCH,
        })
        .expect("protocol completion serializes");
        let object = wire.as_object().expect("protocol completion is an object");
        let expected: std::collections::BTreeSet<&str> = ReviewCompletionMember::ALL
            .into_iter()
            .map(ReviewCompletionMember::name)
            .collect();
        let actual: std::collections::BTreeSet<&str> = object.keys().map(String::as_str).collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn the_closed_grammar_admits_only_the_rendered_forms() {
        for path in [
            "/data",
            "/data/householdCode",
            "/0",
            "/12/op",
            "/0/path",
            "/0/value",
            "/ids",
            "/items",
            "/changeContext",
            "/items/3",
            "/items/3/operation",
            "/items/3/recordId",
            "/items/3/ifMatch",
            "/items/3/patch",
            "/items/3/data",
            "/items/3/data/householdCode",
            "/items/3/patch/0",
            "/items/3/patch/0/path",
            "/selector",
            "/values",
        ] {
            assert!(is_record_request_location(path), "{path}");
        }
        for path in [
            "",
            "data",
            "/data/household-code",
            "/data/a/b",
            "/01/path",
            "/0/from",
            "/items/x",
            "/items/3/other",
            "/items/3/data/a/b",
            "/items/3/patch/0/from",
            "/ids/0",
            "/input/name",
            "/projection",
            "/selector/extra",
            "/values/householdCode",
            "/type",
            "/eventId",
            "/requestId",
            "/resultId",
            "/completedAt",
            "/submissionVersion",
            "/effectDigest",
            "/reason",
        ] {
            assert!(!is_record_request_location(path), "{path}");
        }
        assert!(is_query_parameter_location("$select"));
        assert!(is_query_parameter_location("accessProfile"));
        assert!(is_query_parameter_location("limit"));
        assert!(is_query_parameter_location("cursor"));
        assert!(is_query_parameter_location("pendingManualApplication"));
        assert!(is_query_parameter_location("inputDigest"));
        assert!(is_query_parameter_location("status"));
        assert!(is_query_parameter_location("bbox"));
        assert!(is_query_parameter_location("f"));
        assert!(is_query_parameter_location("query"));
        for retired in ["$top", "$skiptoken", "top", "after"] {
            assert!(!is_query_parameter_location(retired), "{retired}");
        }
        for disallowed_gis in [
            "crs",
            "offset",
            "filter",
            "datetime",
            "properties",
            "sortby",
            "format",
        ] {
            assert!(
                !is_query_parameter_location(disallowed_gis),
                "{disallowed_gis}"
            );
        }
        assert!(!is_query_parameter_location("$expand"));
        assert!(!is_query_parameter_location("select"));
        assert!(!is_query_parameter_location("unknownCanary"));
    }
}

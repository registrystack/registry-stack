// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use registry_platform_oidc::mandate::MandateCheckAnswer;
use serde_json::{json, Map, Value};

use super::context::{AuthorizedActionContext, AuthorizedRequestContext};
use crate::contract::FieldTypeSource;
use crate::correlation::RequestCorrelation;
use crate::cursor::{
    CursorAdapter, CursorBinding, CursorCodec, CursorContinuation, CursorQuery,
    CursorRepresentation,
};
use crate::model::{
    CompiledQueryFilterOperator, CompiledQueryKind, CompiledQuerySortDirection, CompiledRegistry,
    HttpMethod,
};
use crate::mutation::BatchMutationItem;
use crate::postgres::{PostgresRecordMutationService, PostgresRevisionReadService};
use crate::record_profile::RecordRepresentation;

pub type ServiceFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
type ExactReadSelector<'a> =
    dyn FnMut(usize, Option<&HeldReadResponse>) -> Result<bool, ReadServiceError> + Send + 'a;

/// Internal selection for an exact read group whose audit has yet to complete.
pub struct ExactReadSelection<'a>(pub(crate) Box<ExactReadSelector<'a>>);

#[derive(Clone, Eq, PartialEq)]
pub struct HeldReadResponse {
    body: Vec<u8>,
    content_type: ReadResponseContentType,
    strong_etag: Option<Vec<u8>>,
}

impl fmt::Debug for HeldReadResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HeldReadResponse")
            .field("body_bytes", &self.body.len())
            .field("content_type", &self.content_type)
            .field(
                "strong_etag",
                &self.strong_etag.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl HeldReadResponse {
    pub fn from_json(value: &Value) -> Result<Self, ReadServiceError> {
        Self::from_value(value, ReadResponseContentType::Json)
    }

    pub fn from_json_ld(value: &Value) -> Result<Self, ReadServiceError> {
        Self::from_value(value, ReadResponseContentType::JsonLd)
    }

    pub(crate) fn from_registry_record(
        value: &Value,
        representation: RecordRepresentation,
    ) -> Result<Self, ReadServiceError> {
        match representation {
            RecordRepresentation::Json => Self::from_json(value),
            RecordRepresentation::JsonLd => Self::from_json_ld(value),
        }
    }

    pub fn from_geojson(value: &Value) -> Result<Self, ReadServiceError> {
        Self::from_value(value, ReadResponseContentType::GeoJson)
    }

    /// Hold complete, integrity-checked attachment bytes until the audit gate.
    pub fn from_attachment(body: Vec<u8>, content_type: String) -> Result<Self, ReadServiceError> {
        let Some((kind, subtype)) = content_type.split_once('/') else {
            return Err(ReadServiceError::Unavailable);
        };
        if ![kind, subtype].into_iter().all(|part| {
            !part.is_empty()
                && part.len() <= 127
                && part.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(
                            byte,
                            b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-'
                        )
                })
        }) {
            return Err(ReadServiceError::Unavailable);
        }
        Ok(Self {
            body,
            content_type: ReadResponseContentType::Binary(content_type),
            strong_etag: None,
        })
    }

    fn from_value(
        value: &Value,
        content_type: ReadResponseContentType,
    ) -> Result<Self, ReadServiceError> {
        let body = registry_platform_canonical_json::canonicalize_json(value)
            .map_err(|_| ReadServiceError::Unavailable)?;
        Ok(Self {
            body,
            content_type,
            strong_etag: None,
        })
    }

    pub(crate) fn with_strong_etag(mut self, strong_etag: String) -> Self {
        self.strong_etag = Some(strong_etag.into_bytes());
        self
    }

    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    #[must_use]
    pub fn content_type(&self) -> &str {
        self.content_type.as_str()
    }

    #[must_use]
    pub fn strong_etag(&self) -> Option<&[u8]> {
        self.strong_etag.as_deref()
    }
}

/// One record slot's stored file, held until the read's terminal audit is
/// durable. `sha256` is the lowercase hex digest recorded when the file was
/// attached, and the held bytes were checked against it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeldRecordAttachment {
    pub response: HeldReadResponse,
    pub sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum ReadResponseContentType {
    Json,
    JsonLd,
    GeoJson,
    Binary(String),
}

impl ReadResponseContentType {
    fn as_str(&self) -> &str {
        match self {
            Self::Json => "application/json",
            Self::JsonLd => "application/ld+json",
            Self::GeoJson => "application/geo+json",
            Self::Binary(content_type) => content_type,
        }
    }
}

/// Compiler-authorized input for record creation.
pub struct CreateMutationInput<'a> {
    pub route_id: &'a str,
    pub idempotency_key: &'a str,
    pub context: &'a AuthorizedRequestContext,
    pub entity_id: &'a str,
    pub data: serde_json::Map<String, Value>,
    pub response_fields: BTreeSet<String>,
    pub representation: RecordRepresentation,
    pub correlation: &'a RequestCorrelation,
}

/// Compiler-authorized input shared by conditional record mutations.
pub struct ConditionalMutationInput<'a> {
    pub route_id: &'a str,
    pub idempotency_key: &'a str,
    pub if_match: &'a str,
    pub context: &'a AuthorizedRequestContext,
    pub entity_id: &'a str,
    pub record_id: &'a str,
    pub response_fields: BTreeSet<String>,
    pub representation: RecordRepresentation,
    pub correlation: &'a RequestCorrelation,
}

/// Compiler-authorized input for one bounded entity-local batch transaction.
pub struct BatchMutationInput<'a> {
    pub route_id: &'a str,
    pub idempotency_key: &'a str,
    pub context: &'a AuthorizedRequestContext,
    pub entity_id: &'a str,
    pub items: Vec<BatchMutationItem>,
    pub change_context: Option<crate::history_context::ChangeContext>,
    pub response_fields: BTreeSet<String>,
    pub body_bytes: usize,
    pub correlation: &'a RequestCorrelation,
}

/// One invocation whose input and condition keys have been resolved to logical
/// action input IDs. The runtime still validates values, targets and authority.
pub struct ImmediateActionInput<'a> {
    pub route_id: &'a str,
    pub action_id: &'a str,
    pub idempotency_key: &'a str,
    pub context: &'a AuthorizedActionContext,
    pub input: serde_json::Map<String, Value>,
    pub preconditions: BTreeMap<String, String>,
    /// Files sent in the same request for the Action's declared record attachment slots.
    pub attachments: Vec<ActionRequestAttachment>,
    pub body_bytes: usize,
    pub correlation: &'a RequestCorrelation,
}

/// One decoded file from an immediate Action request's `attachments` member.
///
/// `name` is the Action's attachment name, not the record slot id.
pub struct ActionRequestAttachment {
    pub name: String,
    pub content_type: String,
    pub sha256: String,
    pub content: Vec<u8>,
}

/// Exact-ID condition acquisition under an action's selected authority.
pub struct ActionTargetConditionsInput<'a> {
    pub route_id: &'a str,
    pub action_id: &'a str,
    pub context: &'a AuthorizedActionContext,
    pub input: serde_json::Map<String, Value>,
    pub correlation: &'a RequestCorrelation,
}

#[derive(Clone)]
pub struct RecordReadRequest {
    pub entity_id: String,
    pub operation_id: String,
    pub method: HttpMethod,
    pub context: AuthorizedRequestContext,
    /// Exact response fields authorized for this operation. Source plans must
    /// select and process only this set, plus compiler-owned row-boundary
    /// fields from `context`; they must never fetch the profile's wider field
    /// set and rely on response filtering.
    pub selected_fields: BTreeSet<String>,
    pub representation: CursorRepresentation,
    pub adapter: crate::cursor::CursorAdapter,
    pub adapter_origin: Option<String>,
    pub geojson_next_link_prefix: Option<String>,
    pub kind: RecordReadKind,
    /// Hard source-execution result bound. Implementations must apply it in
    /// the database plan before rows are materialized.
    pub maximum_records: usize,
    /// Action IDs whose guard-level availability is evaluated inline on a List read.
    /// Always `None` unless the caller requested `?include=actions&actions=...`.
    pub include_actions: Option<Vec<String>>,
    pub correlation: RequestCorrelation,
}

/// Whether `action` is offered to `profile` for immediate Invoke or Proposal Start.
pub(crate) fn action_offered_to_profile(
    action: &crate::model::CompiledAction,
    profile: &str,
) -> bool {
    match &action.execution {
        crate::model::CompiledActionExecution::Immediate => {
            action.permissions.iter().any(|grant| {
                grant.profile_id == profile
                    && grant
                        .operations
                        .contains(&crate::contract::Operation::Invoke)
            })
        }
        crate::model::CompiledActionExecution::Proposal { .. } => {
            action.permissions.iter().any(|grant| {
                grant.profile_id == profile
                    && grant
                        .operations
                        .contains(&crate::contract::Operation::Start)
            })
        }
    }
}

/// Whether `action` binds an existing target input referencing `entity_id`.
pub(crate) fn action_targets_entity(
    action: &crate::model::CompiledAction,
    entity_id: &str,
) -> bool {
    action.target_uses.iter().any(|use_site| {
        use_site.entity_id == entity_id
            && matches!(
                use_site.source,
                crate::model::CompiledActionTargetUseSource::Input { .. }
            )
    })
}

/// The reference input that a Record of `entity_id` fills when a read reports
/// `action` beside it: the first guarded one, else the first declared. `GET`
/// and `List` both start here, so they judge the same guards.
pub(crate) fn record_target_input<'a>(
    action: &'a crate::model::CompiledAction,
    entity_id: &str,
) -> Option<&'a str> {
    let references = |input_id: &str| {
        action.inputs.iter().any(|input| {
            input.id == input_id
                && matches!(
                    &input.field_type,
                    crate::contract::FieldTypeSource::Reference { target, .. } if target == entity_id
                )
        })
    };
    action
        .requires
        .iter()
        .find(|guard| guard.entity_id == entity_id)
        .map(|guard| guard.input.as_str())
        .filter(|input_id| references(input_id))
        .or_else(|| {
            action
                .inputs
                .iter()
                .map(|input| input.id.as_str())
                .find(|input_id| references(input_id))
        })
}

/// The commit guards that test a value of the Record in `target_input`.
pub(crate) fn target_value_guards<'a>(
    action: &'a crate::model::CompiledAction,
    target_input: &str,
) -> Vec<&'a crate::model::CompiledCommitGuard> {
    action
        .requires
        .iter()
        .filter(|guard| guard.input == target_input && !guard.revision_unchanged)
        .collect()
}

/// Whether a commit guard tests a value of a Record in another input. An
/// availability answer reads the target only, so it cannot promise that the
/// commit passes such a guard.
pub(crate) fn has_value_guards_elsewhere(
    action: &crate::model::CompiledAction,
    target_input: &str,
) -> bool {
    action
        .requires
        .iter()
        .any(|guard| guard.input != target_input && !guard.revision_unchanged)
}

impl fmt::Debug for RecordReadRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecordReadRequest")
            .field("entity_id", &self.entity_id)
            .field("operation_id", &self.operation_id)
            .field("method", &self.method)
            .field("context", &"<redacted>")
            .field("selected_fields", &self.selected_fields)
            .field("representation", &self.representation)
            .field("adapter", &self.adapter)
            .field(
                "adapter_origin",
                &self.adapter_origin.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "geojson_next_link_prefix",
                &self.geojson_next_link_prefix.as_ref().map(|_| "<redacted>"),
            )
            .field("kind", &self.kind)
            .field("maximum_records", &self.maximum_records)
            .field(
                "include_actions",
                &self.include_actions.as_ref().map(Vec::len),
            )
            .finish()
    }
}

#[derive(Clone, Eq, PartialEq)]
pub enum RecordReadKind {
    Get {
        id: String,
    },
    List {
        plan: CompiledReadQuery,
    },
    Lookup {
        selector: CompiledLookupSelector,
    },
    Relationship {
        root_id: String,
        path_id: String,
        plan: CompiledReadQuery,
    },
}

impl fmt::Debug for RecordReadKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Get { id: _ } => formatter
                .debug_struct("Get")
                .field("id", &"<redacted>")
                .finish(),
            Self::List { plan } => formatter.debug_struct("List").field("plan", plan).finish(),
            Self::Lookup { selector } => formatter
                .debug_struct("Lookup")
                .field("selector", selector)
                .finish(),
            Self::Relationship {
                root_id: _,
                path_id,
                plan,
            } => formatter
                .debug_struct("Relationship")
                .field("root_id", &"<redacted>")
                .field("path_id", path_id)
                .field("plan", plan)
                .finish(),
        }
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct CompiledLookupSelector {
    pub route_id: String,
    pub query_operation_id: String,
    pub selector_id: String,
    pub value_origin: crate::contract::LookupValueOrigin,
    pub values: Vec<LookupSelectorValue>,
}

impl fmt::Debug for CompiledLookupSelector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CompiledLookupSelector")
            .field("route_id", &self.route_id)
            .field("query_operation_id", &self.query_operation_id)
            .field("selector_id", &self.selector_id)
            .field("value_origin", &self.value_origin)
            .field(
                "values",
                &self.values.iter().map(|_| "<redacted>").collect::<Vec<_>>(),
            )
            .finish()
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct LookupSelectorValue {
    pub field_id: String,
    pub field_type: FieldTypeSource,
    pub value: String,
}

impl fmt::Debug for LookupSelectorValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LookupSelectorValue")
            .field("field_id", &self.field_id)
            .field("field_type", &self.field_type)
            .field("value", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct CompiledReadQuery {
    pub route_id: String,
    pub query_operation_id: String,
    pub kind: CompiledQueryKind,
    pub cursor_binding: CursorBinding,
    pub cursor_query: CursorQuery,
    pub projection: Vec<ReadProjectionField>,
    pub filter: Option<ReadFilterExpr>,
    pub spatial: Option<ReadSpatialQuery>,
    pub order: Option<ReadOrderClause>,
    pub include_count: bool,
    pub page_size: u16,
    pub temporal_instant: Option<String>,
    pub adapter: crate::cursor::CursorAdapter,
    pub adapter_origin: Option<String>,
    pub continuation: Option<CursorContinuation>,
}

pub(crate) struct CursorQueryReferenceInput<'a> {
    pub route_id: &'a str,
    pub query_operation_id: &'a str,
    pub query_kind: CompiledQueryKind,
    pub selected_profile: &'a str,
    pub projection: Vec<Value>,
    pub filter: Option<Value>,
    pub spatial: Option<Value>,
    pub order: Option<Value>,
    pub page_size: u16,
    pub include_count: bool,
    pub temporal_instant: Option<&'a str>,
    pub scope: Value,
    pub representation: CursorRepresentation,
    pub adapter: CursorAdapter,
    pub adapter_origin: Option<&'a str>,
}

pub(crate) fn cursor_query_reference_value(input: CursorQueryReferenceInput<'_>) -> Value {
    let mut value = Map::new();
    value.insert("routeId".to_owned(), json!(input.route_id));
    value.insert(
        "queryOperationId".to_owned(),
        json!(input.query_operation_id),
    );
    value.insert("queryKind".to_owned(), json!(input.query_kind));
    value.insert("selectedProfile".to_owned(), json!(input.selected_profile));
    value.insert("projection".to_owned(), json!(input.projection));
    value.insert("filter".to_owned(), json!(input.filter));
    value.insert("spatial".to_owned(), json!(input.spatial));
    value.insert("order".to_owned(), json!(input.order));
    value.insert("pageSize".to_owned(), json!(input.page_size));
    value.insert("includeCount".to_owned(), json!(input.include_count));
    value.insert("temporalInstant".to_owned(), json!(input.temporal_instant));
    value.insert("scope".to_owned(), input.scope);
    value.insert("representation".to_owned(), json!(input.representation));
    value.insert("adapter".to_owned(), json!(input.adapter));
    if let Some(origin) = input.adapter_origin {
        value.insert("adapterOrigin".to_owned(), json!(origin));
    }
    Value::Object(value)
}

impl fmt::Debug for CompiledReadQuery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CompiledReadQuery")
            .field("route_id", &self.route_id)
            .field("query_operation_id", &self.query_operation_id)
            .field("kind", &self.kind)
            .field("cursor_binding", &self.cursor_binding)
            .field("cursor_query", &"<redacted>")
            .field("projection", &self.projection)
            .field("filter", &self.filter)
            .field("spatial", &self.spatial)
            .field("order", &self.order)
            .field("include_count", &self.include_count)
            .field("page_size", &self.page_size)
            .field(
                "temporal_instant",
                &self.temporal_instant.as_ref().map(|_| "<redacted>"),
            )
            .field("adapter", &self.adapter)
            .field(
                "continuation",
                &self.continuation.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct ReadSpatialQuery {
    pub bbox: ReadBboxQuery,
}

impl fmt::Debug for ReadSpatialQuery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ReadSpatialQuery(<redacted>)")
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct ReadBboxQuery {
    pub geometry_field: String,
    pub west: String,
    pub south: String,
    pub east: String,
    pub north: String,
    pub maximum_longitude_span_degrees: String,
    pub maximum_latitude_span_degrees: String,
}

impl fmt::Debug for ReadBboxQuery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ReadBboxQuery")
            .field("geometry_field", &self.geometry_field)
            .field("coordinates", &"<redacted>")
            .field("maximum_longitude_span_degrees", &"<redacted>")
            .field("maximum_latitude_span_degrees", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct ReadProjectionField {
    pub field_id: String,
    pub field_type: FieldTypeSource,
}

impl fmt::Debug for ReadProjectionField {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ReadProjectionField")
            .field("field_id", &self.field_id)
            .field("field_type", &self.field_type)
            .finish()
    }
}

#[derive(Clone, Eq, PartialEq)]
pub enum ReadFilterExpr {
    Binary {
        op: ReadLogicalOp,
        left: Box<ReadFilterExpr>,
        right: Box<ReadFilterExpr>,
    },
    Not(Box<ReadFilterExpr>),
    Group(Box<ReadFilterExpr>),
    Predicate(ReadFilterPredicate),
}

impl fmt::Debug for ReadFilterExpr {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadFilterExpr::Binary { op, left, right } => formatter
                .debug_struct("Binary")
                .field("op", op)
                .field("left", left)
                .field("right", right)
                .finish(),
            ReadFilterExpr::Not(expr) => formatter.debug_tuple("Not").field(expr).finish(),
            ReadFilterExpr::Group(expr) => formatter.debug_tuple("Group").field(expr).finish(),
            ReadFilterExpr::Predicate(predicate) => {
                formatter.debug_tuple("Predicate").field(predicate).finish()
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadLogicalOp {
    And,
    Or,
}

#[derive(Clone, Eq, PartialEq)]
pub struct ReadFilterPredicate {
    pub field_id: String,
    pub field_type: FieldTypeSource,
    pub operator: ReadFilterOperator,
    pub values: Vec<String>,
}

impl fmt::Debug for ReadFilterPredicate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ReadFilterPredicate")
            .field("field_id", &self.field_id)
            .field("field_type", &self.field_type)
            .field("operator", &self.operator)
            .field("values", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct ReadOrderClause {
    pub field_id: String,
    pub field_type: FieldTypeSource,
    pub direction: CompiledQuerySortDirection,
}

impl fmt::Debug for ReadOrderClause {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ReadOrderClause")
            .field("field_id", &self.field_id)
            .field("field_type", &self.field_type)
            .field("direction", &self.direction)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ReadFilterOperator {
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
    /// The reference names the given node of its hierarchy or one below it.
    Within,
}

impl ReadFilterOperator {
    #[must_use]
    pub fn compiled_capability(self) -> CompiledQueryFilterOperator {
        match self {
            Self::Eq | Self::Ne => CompiledQueryFilterOperator::Equals,
            Self::Lt | Self::Le | Self::Gt | Self::Ge => CompiledQueryFilterOperator::Range,
            Self::In => CompiledQueryFilterOperator::In,
            Self::IsNull => CompiledQueryFilterOperator::IsNull,
            Self::IsNotNull => CompiledQueryFilterOperator::IsNotNull,
            Self::StartsWith => CompiledQueryFilterOperator::Prefix,
            Self::Contains => CompiledQueryFilterOperator::Contains,
            Self::Within => CompiledQueryFilterOperator::Within,
        }
    }
}

pub(crate) use crate::data::valid_text_search_term;

#[derive(Clone)]
pub struct RecordReadRefusal {
    pub refusal_reason: Option<crate::audit::ReadRefusalReason>,
    pub method: HttpMethod,
    pub operation_id: String,
    pub target_record: Option<String>,
    pub principal: Option<String>,
    /// The issuer `principal` is recorded under, absent where the registry
    /// has one issuer entry.
    pub caller_issuer: Option<String>,
    /// The verified client and authority of the refused call, so the refusal
    /// names a delegated actor by pseudonym as its terminal record would.
    pub(crate) audit_context: Option<crate::audit::RequestAuditContext>,
    pub selected_access_profile: Option<String>,
    pub purpose_present: bool,
    pub acting_for: Option<uuid::Uuid>,
    pub(crate) party_basis: Option<crate::audit::ReadPartyBasis>,
    pub correlation: RequestCorrelation,
}

#[derive(Clone)]
pub struct RevisionReadRequest {
    pub entity_id: String,
    pub operation_id: String,
    pub method: HttpMethod,
    pub record_id: String,
    pub revision: Option<i64>,
    pub context: AuthorizedRequestContext,
    pub selected_fields: BTreeSet<String>,
    pub representation: CursorRepresentation,
    pub maximum_records: usize,
    pub correlation: RequestCorrelation,
    /// What decides whether a revision may name the Proposal that produced it.
    /// Absent when the deployment serves no Proposal Actions.
    pub(crate) proposal_links: Option<ProposalLinkAccess>,
}

/// The Proposal read authority of one revision read, per Action, and the
/// service that applies it. A revision names a Proposal only when the same
/// check a Proposal read applies admits the caller.
#[derive(Clone)]
pub(crate) struct ProposalLinkAccess {
    pub(crate) mutations: Arc<PostgresRecordMutationService>,
    pub(crate) authorities: BTreeMap<String, crate::postgres::ProposalAuthority>,
}

/// Authorized stored-record history query. The plan's snapshot scope carries
/// an exact reference, or requests one capture on the first page. It must never
/// be executed against live record relations.
#[derive(Clone)]
pub struct SnapshotReadRequest {
    pub entity_id: String,
    pub operation_id: String,
    pub method: HttpMethod,
    pub context: AuthorizedRequestContext,
    pub selected_fields: BTreeSet<String>,
    pub plan: CompiledReadQuery,
    pub maximum_records: usize,
    pub correlation: RequestCorrelation,
}

impl fmt::Debug for SnapshotReadRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SnapshotReadRequest")
            .field("entity_id", &self.entity_id)
            .field("operation_id", &self.operation_id)
            .field("context", &"<redacted>")
            .field("plan", &self.plan)
            .field("maximum_records", &self.maximum_records)
            .finish()
    }
}

impl fmt::Debug for RevisionReadRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RevisionReadRequest")
            .field("entity_id", &self.entity_id)
            .field("operation_id", &self.operation_id)
            .field("method", &self.method)
            .field("record_id", &"<redacted>")
            .field("revision", &self.revision.map(|_| "<redacted>"))
            .field("context", &"<redacted>")
            .field("selected_fields", &self.selected_fields)
            .field("maximum_records", &self.maximum_records)
            .finish()
    }
}

/// Revision and record refusals carry the same minimized audit fields.
pub type RevisionReadRefusal = RecordReadRefusal;

impl fmt::Debug for RecordReadRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecordReadRefusal")
            .field("method", &self.method)
            .field("operation_id", &self.operation_id)
            .field(
                "target_record",
                &self.target_record.as_ref().map(|_| "<redacted>"),
            )
            .field("principal", &self.principal.as_ref().map(|_| "<redacted>"))
            .field("selected_access_profile", &self.selected_access_profile)
            .field("purpose_present", &self.purpose_present)
            .finish()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadRuntimeIdentity {
    pub package_revision: String,
    pub schema_fingerprint: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadServiceError {
    Unavailable,
    CursorInvalid,
    /// A stored snapshot holds bytes no JSON reader accepts. The read cannot
    /// answer from that row, and the refusal names the row rather than the
    /// transport so a corrupted snapshot is not retried as an outage.
    SnapshotUnreadable,
    /// A stored field envelope could not be opened at the response edge, or
    /// the key state an encrypted field requires is absent. The refusal names
    /// the failure class only, never the value or the envelope bytes.
    FieldEncryptionUnavailable,
    /// The caller sent `Registry-Acting-For` naming a party they do not hold
    /// an active, in-window membership for under the grant's membership sources.
    ActingForNotHeld,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActingForSourceQuery {
    pub source_record_type: String,
    pub key_record_type: String,
    pub admitted_profiles: Vec<String>,
    /// Whether an admitted profile's grant on the source reads its validity
    /// fields. The list omits a bound otherwise.
    pub discloses_valid_from: bool,
    pub discloses_valid_until: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActingForPartiesRequest {
    pub claims: super::VerifiedRequestClaims,
    pub sources: Vec<ActingForSourceQuery>,
    pub limit: Option<u16>,
    pub cursor: Option<String>,
    pub correlation: crate::correlation::RequestCorrelation,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActingForPartySource {
    pub record_type: String,
    pub profiles: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActingForParty {
    pub party: uuid::Uuid,
    pub record_type: String,
    pub sources: Vec<ActingForPartySource>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActingForPartiesPageInfo {
    pub has_more: bool,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActingForPartiesPage {
    pub parties: Vec<ActingForParty>,
    pub page_info: ActingForPartiesPageInfo,
}

/// Record reads execute only after the HTTP layer has selected and authorized
/// one finite compiled access profile. Implementations must apply the supplied
/// projection, result bound, and row boundaries in the database transaction;
/// the HTTP response projection is only defense in depth.
pub trait RecordReadService: Send + Sync {
    /// Read the separate access log only after current GET and subject ownership
    /// have both been established. The default backend releases nothing.
    fn access_log(
        &self,
        _request: RecordReadRequest,
        _cursor: Option<String>,
        _limit: u16,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        Box::pin(async { Err(ReadServiceError::Unavailable) })
    }

    fn get(
        &self,
        request: RecordReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>>;

    /// Execute a bounded set of exact reads with the ordinary Get projection,
    /// concealment, and audit for every item.
    fn get_many(
        &self,
        requests: Vec<RecordReadRequest>,
    ) -> ServiceFuture<'_, Result<Vec<Option<HeldReadResponse>>, ReadServiceError>> {
        Box::pin(async move {
            use super::record_batch_read::{MAXIMUM_BATCH_IDS, MAXIMUM_BATCH_RESPONSE_BYTES};
            if requests.is_empty()
                || requests.len() > MAXIMUM_BATCH_IDS
                || requests
                    .iter()
                    .any(|request| !matches!(request.kind, RecordReadKind::Get { .. }))
            {
                return Err(ReadServiceError::Unavailable);
            }
            let mut items = Vec::with_capacity(requests.len());
            // Reserve room for the envelope, item IDs and concealed outcomes.
            let mut remaining = MAXIMUM_BATCH_RESPONSE_BYTES - 128 * requests.len();
            for request in requests {
                let item = self.get(request).await?;
                if let Some(record) = &item {
                    remaining = remaining
                        .checked_sub(record.body().len())
                        .ok_or(ReadServiceError::Unavailable)?;
                }
                items.push(item);
            }
            Ok(items)
        })
    }

    /// Project exact reads provisionally. Complete access logging only when
    /// the caller retains the group, and before returning success.
    fn get_many_if<'a>(
        &'a self,
        _requests: Vec<RecordReadRequest>,
        _retain: ExactReadSelection<'a>,
    ) -> ServiceFuture<'a, Result<bool, ReadServiceError>> {
        Box::pin(async { Err(ReadServiceError::Unavailable) })
    }

    /// Download one exact retained Proposal attachment under current GET authority.
    fn attachment(
        &self,
        _request: RecordReadRequest,
        _slot_id: String,
        _proposal_version: u32,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        Box::pin(async { Err(ReadServiceError::Unavailable) })
    }

    /// Download one record slot's file after the record itself is visible to
    /// the selected profile's GET authority. The HTTP layer has already
    /// checked the profile's slot grant. The default backend releases nothing.
    fn record_attachment(
        &self,
        _request: RecordReadRequest,
        _slot_id: String,
    ) -> ServiceFuture<'_, Result<Option<HeldRecordAttachment>, ReadServiceError>> {
        Box::pin(async { Err(ReadServiceError::Unavailable) })
    }

    fn list(
        &self,
        request: RecordReadRequest,
    ) -> ServiceFuture<'_, Result<HeldReadResponse, ReadServiceError>>;

    /// List the parties the non-delegated caller may act for now, across eligible
    /// membership sources.
    fn list_acting_for_parties(
        &self,
        _request: ActingForPartiesRequest,
    ) -> ServiceFuture<'_, Result<ActingForPartiesPage, ReadServiceError>> {
        Box::pin(async { Err(ReadServiceError::Unavailable) })
    }

    /// Check a single source under the calling service's admitted profile.
    fn check_mandate(
        &self,
        _check: super::AdmittedMandateCheck,
    ) -> ServiceFuture<'_, Result<MandateCheckAnswer, ReadServiceError>> {
        Box::pin(async { Err(ReadServiceError::Unavailable) })
    }

    fn lookup(
        &self,
        request: RecordReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>>;

    fn refusal(
        &self,
        _request: RecordReadRefusal,
    ) -> ServiceFuture<'_, Result<(), ReadServiceError>> {
        Box::pin(async { Ok(()) })
    }
}

/// Revision reads operate only on the canonical internal revision journal.
/// The HTTP layer must select and authorize one compiled profile before
/// invoking this boundary.
pub trait RevisionReadService: Send + Sync {
    fn detail(
        &self,
        request: RevisionReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>>;

    fn list(
        &self,
        request: RevisionReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>>;

    fn refusal(
        &self,
        _request: RevisionReadRefusal,
    ) -> ServiceFuture<'_, Result<(), ReadServiceError>> {
        Box::pin(async { Ok(()) })
    }
}

pub trait ReadinessProbe: Send + Sync {
    fn is_ready(&self) -> ServiceFuture<'_, bool>;
}

/// A distinct execution boundary for historical rows and retained schemas.
pub trait SnapshotReadService: Send + Sync {
    fn list(
        &self,
        request: SnapshotReadRequest,
    ) -> ServiceFuture<'_, Result<HeldReadResponse, ReadServiceError>>;

    fn refusal(
        &self,
        request: RecordReadRefusal,
    ) -> ServiceFuture<'_, Result<(), ReadServiceError>>;
}

#[derive(Clone)]
pub struct HttpService {
    pub(crate) posture: registry_platform_config::PostureReport,
    pub(crate) registry: Arc<CompiledRegistry>,
    pub(crate) identity: ReadRuntimeIdentity,
    pub(crate) records: Arc<dyn RecordReadService>,
    pub(crate) revisions: Option<Arc<dyn RevisionReadService>>,
    pub(crate) snapshots: Option<Arc<dyn SnapshotReadService>>,
    pub(crate) cursors: Arc<CursorCodec>,
    pub(crate) mutations: Option<Arc<PostgresRecordMutationService>>,
    pub(crate) statistics: Option<Arc<crate::postgres::PostgresStatisticsService>>,
    pub(crate) external_views: Option<Arc<dyn super::external_views::ExternalViewService>>,
    pub(crate) review_completions: Option<Arc<crate::review_store::ReviewCompletionReceiver>>,
    pub(crate) readiness: Arc<dyn ReadinessProbe>,
    pub(crate) public_origin: Option<crate::runtime_config::PublicOrigin>,
    /// Active field-encryption key state. `None` is acceptable only while the
    /// active package declares no encrypted field; per-entity admission at the
    /// dispatch entry points enforces that boundary.
    pub(crate) field_encryption: Option<Arc<crate::field_encryption::FieldEncryptionService>>,
}

impl HttpService {
    pub(crate) fn read_refusal(
        &self,
        operation: crate::contract::Operation,
        request: RecordReadRefusal,
    ) -> ServiceFuture<'_, Result<(), ReadServiceError>> {
        if operation == crate::contract::Operation::Snapshot {
            match &self.snapshots {
                Some(snapshots) => snapshots.refusal(request),
                None => Box::pin(async { Err(ReadServiceError::Unavailable) }),
            }
        } else {
            self.records.refusal(request)
        }
    }

    #[must_use]
    pub fn new(
        registry: Arc<CompiledRegistry>,
        identity: ReadRuntimeIdentity,
        records: Arc<dyn RecordReadService>,
        readiness: Arc<dyn ReadinessProbe>,
        cursors: Arc<CursorCodec>,
    ) -> Self {
        Self {
            posture: registry_platform_config::PostureReport::new(
                registry_platform_config::DeclaredPosture {
                    posture: registry_platform_config::Posture::Production,
                    source: registry_platform_config::PostureSource::Default,
                },
            ),
            registry,
            identity,
            records,
            revisions: None,
            snapshots: None,
            cursors,
            mutations: None,
            statistics: None,
            external_views: None,
            review_completions: None,
            readiness,
            public_origin: None,
            field_encryption: None,
        }
    }

    pub(crate) fn with_posture(mut self, posture: registry_platform_config::PostureReport) -> Self {
        self.posture = posture;
        self
    }

    /// Serve under `declared`, as startup does after it reads the posture.
    #[doc(hidden)]
    #[must_use]
    pub fn with_declared_posture_for_test(
        self,
        declared: registry_platform_config::DeclaredPosture,
    ) -> Self {
        self.with_posture(registry_platform_config::PostureReport::new(declared))
    }

    pub(crate) fn with_external_views(
        mut self,
        service: Arc<dyn super::external_views::ExternalViewService>,
    ) -> Self {
        self.external_views = Some(service);
        self
    }

    /// Install the package-fenced statistical dataset service.
    #[must_use]
    pub fn with_statistics(
        mut self,
        service: Arc<crate::postgres::PostgresStatisticsService>,
    ) -> Self {
        self.statistics = Some(service);
        self
    }

    /// Install active field-encryption key state. Startup calls this exactly
    /// when the active package declares an encrypted field and the data key
    /// resolved successfully.
    #[must_use]
    pub fn with_field_encryption(
        mut self,
        service: Arc<crate::field_encryption::FieldEncryptionService>,
    ) -> Self {
        self.field_encryption = Some(service);
        self
    }

    /// The active field-encryption key state, when one was installed.
    #[must_use]
    pub fn field_encryption(
        &self,
    ) -> Option<&Arc<crate::field_encryption::FieldEncryptionService>> {
        self.field_encryption.as_ref()
    }

    #[must_use]
    pub fn with_public_origin(mut self, origin: crate::runtime_config::PublicOrigin) -> Self {
        self.public_origin = Some(origin);
        self
    }

    #[must_use]
    pub fn with_postgres_mutations(
        mut self,
        mutations: Arc<PostgresRecordMutationService>,
    ) -> Self {
        self.mutations = Some(mutations);
        self
    }

    #[must_use]
    pub fn with_review_completions(
        mut self,
        receiver: Arc<crate::review_store::ReviewCompletionReceiver>,
    ) -> Self {
        self.review_completions = Some(receiver);
        self
    }

    #[must_use]
    pub fn with_postgres_revisions(mut self, revisions: Arc<PostgresRevisionReadService>) -> Self {
        self.revisions = Some(revisions);
        self
    }

    #[must_use]
    pub fn with_revisions(mut self, revisions: Arc<dyn RevisionReadService>) -> Self {
        self.revisions = Some(revisions);
        self
    }

    #[must_use]
    pub fn with_snapshots(mut self, snapshots: Arc<dyn SnapshotReadService>) -> Self {
        self.snapshots = Some(snapshots);
        self
    }
}

#[cfg(test)]
mod attachment_response_tests {
    use super::HeldReadResponse;

    #[test]
    fn attachment_bytes_remain_exact_and_content_type_cannot_inject_headers() {
        let bytes = vec![0, 255, 13, 10, 1];
        let held =
            HeldReadResponse::from_attachment(bytes.clone(), "application/octet-stream".to_owned())
                .unwrap();
        assert_eq!(held.body(), bytes);
        assert_eq!(held.content_type(), "application/octet-stream");
        for value in [
            "text/plain\r\nX-Injected: yes",
            "text/html; charset=utf-8",
            "image/*",
            "plain",
            "text/plain/extra",
            "/plain",
            "text/",
        ] {
            assert!(
                HeldReadResponse::from_attachment(vec![1], value.to_owned()).is_err(),
                "invalid content type accepted"
            );
        }
    }
}

#[cfg(test)]
mod filter_operand_tests {
    use super::valid_text_search_term;
    use crate::contract::FieldTypeSource;

    #[test]
    fn text_search_terms_use_query_and_maximum_bounds_without_stored_value_constraints() {
        let bounded = FieldTypeSource::String {
            min_length: 8,
            max_length: 12,
        };
        assert!(valid_text_search_term("a", &bounded));
        assert!(valid_text_search_term("", &bounded));
        assert!(!valid_text_search_term(&"a".repeat(13), &bounded));

        let vocabulary = FieldTypeSource::VocabularyCode {
            vocabulary: "status".to_owned(),
            values: vec!["active".to_owned()],
        };
        assert!(valid_text_search_term("ACT", &vocabulary));
        assert!(valid_text_search_term("", &vocabulary));
        assert!(!valid_text_search_term(
            &"a".repeat(crate::query::MAX_LITERAL_BYTES + 1),
            &vocabulary
        ));
        assert!(!valid_text_search_term("line\nbreak", &vocabulary));
        assert!(!valid_text_search_term("1", &FieldTypeSource::Int64));
    }
}

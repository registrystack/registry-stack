//! Client-owned tolerant response wire models.
//!
//! Casework core models remain closed because the runtime uses them for
//! governed input. These shapes exist only at the HTTP client boundary, where
//! additive response members are compatible. Each DTO is serialized back to
//! its known shape and decoded through the strict core model so known field
//! bounds and semantic readers still run. Governed policy closures bypass
//! these DTOs because their complete contents are digest-covered.

use std::{collections::BTreeMap, marker::PhantomData};

use registry_casework_core::ReviewPolicyClosure;
use registry_review_client::ReviewAskWantsWire;
use serde::{
    de::{DeserializeOwned, IntoDeserializer},
    Deserialize, Deserializer, Serialize, Serializer,
};
use serde_json::Value;

// These readers run after duplicate-safe JSON parsing. Require the wire kind
// before Serde can normalize positional objects or externally tagged units.
#[derive(Serialize)]
#[serde(transparent)]
pub(crate) struct ResponseObject<T>(T);

impl<'de, T: DeserializeOwned> Deserialize<'de> for ResponseObject<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let object = serde_json::Map::deserialize(deserializer)?;
        serde_json::from_value(Value::Object(object))
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

fn deserialize_string_enum<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(String::deserialize(deserializer)?.into_deserializer())
}

fn deserialize_optional_string_enum<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<String>::deserialize(deserializer)?
        .map(|value| T::deserialize(value.into_deserializer()))
        .transpose()
}

// A nullable member can still be required on the wire. An explicit reader
// prevents Serde from interpreting a missing member as None.
fn required_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer)
}

fn present_duration_unit<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<u32>, D::Error> {
    u32::deserialize(deserializer).map(Some)
}

fn document_sha256<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let digest = String::deserialize(deserializer)?;
    if digest.len() == 64
        && digest
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        Ok(digest)
    } else {
        Err(serde::de::Error::custom("invalid document digest"))
    }
}

fn download_method<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let method = String::deserialize(deserializer)?;
    if method == "GET" {
        Ok(method)
    } else {
        Err(serde::de::Error::custom("invalid download method"))
    }
}

fn download_identifier<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let value = String::deserialize(deserializer)?;
    if !value.trim().is_empty() && value.len() <= 128 && !value.chars().any(char::is_control) {
        Ok(value)
    } else {
        Err(serde::de::Error::custom("invalid download identifier"))
    }
}

fn download_path<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let path = String::deserialize(deserializer)?;
    if path.len() <= 8192
        && path.starts_with('/')
        && !path.starts_with("//")
        && !path.starts_with("/\\")
        && !path.chars().any(char::is_control)
    {
        Ok(path)
    } else {
        Err(serde::de::Error::custom("invalid download path"))
    }
}

pub(crate) trait ClientResponse: Sized {
    type Wire: serde::de::DeserializeOwned;

    fn from_wire(wire: Self::Wire) -> Self;
}

pub(crate) struct Validated<T, W> {
    value: T,
    _wire: PhantomData<W>,
}

impl<T, W> Validated<T, W> {
    fn into_inner(self) -> T {
        self.value
    }
}

impl<'de, T, W> Deserialize<'de> for Validated<T, W>
where
    T: DeserializeOwned,
    W: Deserialize<'de> + Serialize,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = W::deserialize(deserializer)?;
        let known = serde_json::to_value(wire).map_err(serde::de::Error::custom)?;
        let value = serde_json::from_value(known).map_err(serde::de::Error::custom)?;
        Ok(Self {
            value,
            _wire: PhantomData,
        })
    }
}

macro_rules! response_wire {
    ($wire:ident => $response:ty { $($(#[$attribute:meta])* $field:ident: $field_type:ty),+ $(,)? }) => {
        #[derive(Deserialize, Serialize)]
        #[serde(rename_all = "camelCase")]
        pub(crate) struct $wire {
            $($(#[$attribute])* $field: $field_type),+
        }

        impl ClientResponse for $response {
            type Wire = Validated<$response, ResponseObject<$wire>>;

            fn from_wire(wire: Self::Wire) -> Self {
                wire.into_inner()
            }
        }
    };
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct IssuerPrincipalWire {
    issuer: String,
    subject: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct SubjectBindingWire {
    source: String,
    #[serde(rename = "type")]
    subject_type: String,
    id: String,
    version: String,
    digest: registry_casework_core::ContentDigest,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct PolicyBindingWire {
    id: String,
    version: String,
    digest: registry_casework_core::ContentDigest,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct DirectoryMemberWire {
    issuer: String,
    subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct QueueRecordWire {
    id: String,
    label: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewContextContractWire {
    id: String,
    revision: registry_casework_core::ContentDigest,
    schema_digest: registry_casework_core::ContentDigest,
}

#[derive(Deserialize, Serialize)]
#[serde(
    tag = "mode",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
enum ReviewContextPolicyWire {
    Submitted {},
    CurrentSource {
        provider: String,
        contract: ReviewContextContractWire,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct RoutingConditionWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stage: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    fields: BTreeMap<String, RoutingPredicateWire>,
}

enum RoutingPredicateWire {
    Equals(Value),
    OneOf(Vec<Value>),
}

impl<'de> Deserialize<'de> for RoutingPredicateWire {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mut object = serde_json::Map::<String, Value>::deserialize(deserializer)?;
        match (object.remove("equals"), object.remove("oneOf")) {
            (Some(value), None) => Ok(Self::Equals(value)),
            (None, Some(Value::Array(values))) => Ok(Self::OneOf(values)),
            _ => Err(serde::de::Error::custom("invalid routing predicate")),
        }
    }
}

impl Serialize for RoutingPredicateWire {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let value = match self {
            Self::Equals(value) => serde_json::json!({"equals": value}),
            Self::OneOf(values) => serde_json::json!({"oneOf": values}),
        };
        value.serialize(serializer)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct RoutingRuleWire {
    id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    because: String,
    when: RoutingConditionWire,
    queue: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewStageAsksPolicyWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    answer_within: Option<ResponseObject<ElapsedDurationWire>>,
    #[serde(default, deserialize_with = "deserialize_string_enum")]
    on_due: registry_casework_core::ReviewAskOnDue,
    #[serde(default)]
    pause_clocks: bool,
    #[serde(default)]
    require_answer_before_approval: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewStagePolicyWire {
    id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    public_progress_code: Option<registry_review_client::ReviewProgressCode>,
    queue: String,
    deciding_profiles: Vec<String>,
    required_approvals: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    outcomes: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_string_enum")]
    negative_decisions: registry_casework_core::ReviewNegativeDecisionMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    asks: Option<ResponseObject<ReviewStageAsksPolicyWire>>,
    exclude_initiator: bool,
    exclude_previous_stage_reviewers: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewRetentionPolicyWire {
    terminal_retention_days: u32,
    accountability_retention_days: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewOutcomePolicyWire {
    id: String,
    label: String,
    settlement: registry_casework_core::ReviewOutcomeSettlement,
    reason_required: bool,
    public_reason: registry_casework_core::ReviewPublicReasonRule,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    maximum_public_reason_length: Option<u32>,
    #[serde(default)]
    result_required: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewPolicyWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resubmission: Option<registry_casework_core::ReviewResubmissionPolicy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    correctable: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    required_answers: BTreeMap<String, registry_casework_core::RequiredReviewAnswer>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    answer_roles: BTreeMap<String, registry_casework_core::ReviewAnswerRole>,
    id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    version: String,
    purpose: registry_casework_core::ReviewPurpose,
    context: ReviewContextPolicyWire,
    #[serde(default)]
    routing: Vec<RoutingRuleWire>,
    stages: Vec<ResponseObject<ReviewStagePolicyWire>>,
    #[serde(default)]
    clocks: Vec<String>,
    retention: ReviewRetentionPolicyWire,
    display_schema: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    result_schema: Option<Value>,
    #[serde(default)]
    outcomes: Vec<ReviewOutcomePolicyWire>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewContextProviderPolicyWire {
    id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    capabilities: Vec<registry_casework_core::ReviewContextCapability>,
    source_namespace: String,
    deployment_ref: String,
    #[serde(default)]
    service_profiles: BTreeMap<registry_casework_core::ReviewContextCapability, String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct CalendarPolicyWire {
    id: String,
    timezone: String,
    working_weekdays: Vec<registry_casework_core::WorkingWeekday>,
    holiday_set: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct SubjectClockAnchorWire {
    #[serde(rename = "type", deserialize_with = "deserialize_string_enum")]
    kind: registry_casework_core::SubjectClockAnchorType,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct StageClockAnchorWire {
    #[serde(rename = "type", deserialize_with = "deserialize_string_enum")]
    kind: registry_casework_core::StageClockAnchorType,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ElapsedDurationWire {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_duration_unit"
    )]
    minutes: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_duration_unit"
    )]
    hours: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_duration_unit"
    )]
    days: Option<u32>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct WorkingDaysWire {
    working_days: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct WorkingDaysBeforeWire {
    before: WorkingDaysWire,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ClockReminderWire {
    id: String,
    before: WorkingDaysWire,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ClockReassignmentWire {
    queue: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ClockStepActionWire {
    reassign: ClockReassignmentWire,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ClockStepWire {
    id: String,
    because: String,
    at: registry_casework_core::ClockStepInstant,
    action: ClockStepActionWire,
}

#[derive(Deserialize, Serialize)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
enum ClockPolicyWire {
    Subject {
        id: String,
        anchor: ResponseObject<SubjectClockAnchorWire>,
        after: ResponseObject<ElapsedDurationWire>,
    },
    Stage {
        id: String,
        anchor: ResponseObject<StageClockAnchorWire>,
        calendar: String,
        after: WorkingDaysWire,
        due_time: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at_risk: Option<WorkingDaysBeforeWire>,
        #[serde(default)]
        reminders: Vec<ClockReminderWire>,
        #[serde(default)]
        steps: Vec<ClockStepWire>,
    },
}

response_wire!(DescriptionWire => registry_casework_core::Description {
    project_id: String,
    policy_version: String,
    queues: Vec<QueueRecordWire>,
    review_policies: Vec<ResponseObject<ReviewPolicyWire>>,
    context_providers: Vec<ReviewContextProviderPolicyWire>,
    calendars: Vec<ResponseObject<CalendarPolicyWire>>,
    clocks: Vec<ResponseObject<ClockPolicyWire>>,
});

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct TeamRecordWire {
    id: String,
    members: Vec<DirectoryMemberWire>,
    supervisors: Vec<DirectoryMemberWire>,
    served_queues: Vec<String>,
    revision: i64,
}

response_wire!(OperatorReviewRequestWire => registry_casework_core::OperatorReviewRequest {
    request_id: uuid::Uuid,
    #[serde(deserialize_with = "deserialize_string_enum")]
    state: registry_casework_core::OperatorReviewState,
    created_at: chrono::DateTime<chrono::Utc>,
});

response_wire!(OperatorReviewRequestPageWire => registry_casework_core::OperatorReviewRequestPage {
    items: Vec<ResponseObject<OperatorReviewRequestWire>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_cursor: Option<uuid::Uuid>,
});

fn present_generation<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<i64>, D::Error> {
    i64::deserialize(deserializer).map(Some)
}

response_wire!(CompletionDeliveryWire => registry_casework_core::CompletionDelivery {
    event_id: uuid::Uuid,
    request_id: uuid::Uuid,
    #[serde(deserialize_with = "deserialize_string_enum")]
    state: registry_casework_core::CompletionDeliveryState,
    attempts: u16,
    #[serde(default, deserialize_with = "deserialize_optional_string_enum", skip_serializing_if = "Option::is_none")]
    last_failure_class: Option<registry_casework_core::CompletionFailureClass>,
    #[serde(default, deserialize_with = "present_generation", skip_serializing_if = "Option::is_none")]
    redelivery_generation: Option<i64>,
    completed_at: chrono::DateTime<chrono::Utc>,
    updated_at: chrono::DateTime<chrono::Utc>,
});

response_wire!(CompletionDeliveryPageWire => registry_casework_core::CompletionDeliveryPage {
    items: Vec<ResponseObject<CompletionDeliveryWire>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_cursor: Option<uuid::Uuid>,
});

response_wire!(DirectoryResponseWire => registry_casework_core::DirectoryResponse {
    revision: i64,
    teams: Vec<TeamRecordWire>,
});

response_wire!(AbsenceRecordWire => registry_casework_core::AbsenceRecord {
    absence_id: uuid::Uuid,
    person: IssuerPrincipalWire,
    from: chrono::DateTime<chrono::Utc>,
    until: chrono::DateTime<chrono::Utc>,
    cover: IssuerPrincipalWire,
    revision: i64,
});

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AbsenceListWire {
    directory_revision: i64,
    items: Vec<AbsenceRecordWire>,
    #[serde(default)]
    next_cursor: Option<String>,
}

impl ClientResponse for registry_casework_core::AbsenceList {
    type Wire = Validated<Self, AbsenceListWire>;

    fn from_wire(wire: Self::Wire) -> Self {
        wire.into_inner()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct TaskPermissionWire {
    collection: String,
    operations: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct BookingTaskPermissionWire {
    service: String,
    location: String,
    actions: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
enum TaskGrantBoundsWire {
    Evidence {
        requirement: String,
    },
    Breg {
        permissions: Vec<TaskPermissionWire>,
    },
    Booking {
        permissions: Vec<BookingTaskPermissionWire>,
    },
    #[serde(rename = "scheduling")]
    LegacyScheduling {
        permissions: Vec<BookingTaskPermissionWire>,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct EvidenceRequesterContextWire {
    requester_tags: Vec<String>,
    audience: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct TaskTemplatePreviewWire {
    id: String,
    version: String,
    label: String,
    agent: IssuerPrincipalWire,
    client: String,
    resource: String,
    scopes: Vec<String>,
    purpose: String,
    bounds: TaskGrantBoundsWire,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    evidence_context: Option<EvidenceRequesterContextWire>,
    subjects: BTreeMap<String, Value>,
    #[serde(default)]
    authorization_mode: registry_casework_core::TaskAuthorizationMode,
    lifetime_seconds: u64,
}

response_wire!(TaskTemplatePreviewsWire => registry_casework_core::TaskTemplatePreviews {
    task_revision: i64,
    templates: Vec<TaskTemplatePreviewWire>,
});

response_wire!(TaskGrantViewWire => registry_casework_core::TaskGrantView {
    id: uuid::Uuid,
    template_id: String,
    template_version: String,
    agent: IssuerPrincipalWire,
    client: String,
    resource: String,
    scopes: Vec<String>,
    purpose: String,
    bounds: TaskGrantBoundsWire,
    #[serde(default)] evidence_context: Option<EvidenceRequesterContextWire>,
    #[serde(default)] authorization_mode: registry_casework_core::TaskAuthorizationMode,
    expires_at: u64,
    invalidated: bool,
});

#[derive(Deserialize, Serialize)]
pub(crate) struct TaskGrantListWire {
    grants: Vec<TaskGrantViewWire>,
}

impl ClientResponse for registry_casework_core::TaskGrantList {
    type Wire = Validated<Self, TaskGrantListWire>;

    fn from_wire(wire: Self::Wire) -> Self {
        wire.into_inner()
    }
}

response_wire!(TaskGrantRevocationWire => registry_casework_core::TaskGrantRevocation {
    id: uuid::Uuid,
    invalidated: bool,
});

response_wire!(TaskAssertionResponseWire => registry_casework_core::TaskAssertionResponse {
    assertion: String,
    expires_at: u64,
    grant_expires_at: u64,
});

response_wire!(TaskGrantStatusWire => registry_casework_core::TaskGrantStatus {
    active: bool,
    #[serde(default)] grant: Option<TaskGrantStatusDetailsWire>,
});

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct TaskGrantStatusDetailsWire {
    grant_id: uuid::Uuid,
    source_issuer: String,
    principal: String,
    client: String,
    resource: String,
    purpose: String,
    bounds: TaskGrantBoundsWire,
    subjects: BTreeMap<String, Value>,
    expires_at: u64,
}

response_wire!(ReviewTaskDraftWire => registry_casework_core::ReviewTaskDraft {
    task_id: uuid::Uuid,
    author: IssuerPrincipalWire,
    body: Value,
    revision: i64,
    updated_at: chrono::DateTime<chrono::Utc>,
});

response_wire!(ReviewFollowUpWire => registry_casework_core::ReviewFollowUp {
    request_id: uuid::Uuid,
    followup_id: uuid::Uuid,
    question: String,
    prompt: String,
    optional: bool,
    input: ResponseObject<registry_casework_core::FollowUpInput>,
    asked_at: chrono::DateTime<chrono::Utc>,
    replied_at: Option<chrono::DateTime<chrono::Utc>>,
    reply: Option<ResponseObject<registry_casework_core::FollowUpReply>>,
});

response_wire!(ReviewFollowUpsWire => registry_casework_core::ReviewFollowUps {
    items: Vec<ResponseObject<ReviewFollowUpWire>>,
});

response_wire!(ReviewSuccessorWire => registry_casework_core::ReviewSuccessor {
    previous: ResponseObject<registry_casework_core::ReviewAnswerReference>,
    accepted: ResponseObject<registry_casework_core::ReviewRequestAccepted>,
});

response_wire!(ReviewTaskFileWire => registry_casework_core::ReviewTaskFile {
    file: ReviewResultFileWire,
    #[serde(deserialize_with = "deserialize_string_enum")]
    status: registry_casework_core::ReviewTaskFileStatus,
});

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewResultFileWire {
    document_id: uuid::Uuid,
    version_id: uuid::Uuid,
    digest: String,
    media_type: String,
    byte_size: u64,
}

response_wire!(ReviewHistoryEntryWire => registry_casework_core::ReviewHistoryEntry {
    event_id: uuid::Uuid,
    request_id: uuid::Uuid,
    #[serde(default)] task_id: Option<uuid::Uuid>,
    kind: String,
    #[serde(default)] actor_ref: Option<String>,
    #[serde(default)] detail: Value,
    occurred_at: chrono::DateTime<chrono::Utc>,
});

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ReviewHistoryPageWire {
    items: Vec<ReviewHistoryEntryWire>,
    #[serde(default)]
    next_cursor: Option<uuid::Uuid>,
}

impl ClientResponse for registry_casework_core::ReviewHistoryPage {
    type Wire = Validated<Self, ReviewHistoryPageWire>;

    fn from_wire(wire: Self::Wire) -> Self {
        wire.into_inner()
    }
}

enum ReviewTaskStateWire {
    Open,
    Held { holder: IssuerPrincipalWire },
    Decided,
}

#[derive(Deserialize)]
struct HeldStateWire {
    holder: ResponseObject<IssuerPrincipalWire>,
}

impl<'de> Deserialize<'de> for ReviewTaskStateWire {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mut value = Value::deserialize(deserializer)?;
        if let Some(state) = value.as_str() {
            return match state {
                "open" => Ok(Self::Open),
                "decided" => Ok(Self::Decided),
                _ => Err(serde::de::Error::custom("unknown review task state")),
            };
        }
        let object = value
            .as_object_mut()
            .ok_or_else(|| serde::de::Error::custom("invalid review task state"))?;
        let held = object
            .remove("held")
            .ok_or_else(|| serde::de::Error::custom("missing held review task state"))?;
        let ResponseObject(held) = serde_json::from_value::<ResponseObject<HeldStateWire>>(held)
            .map_err(serde::de::Error::custom)?;
        Ok(Self::Held {
            holder: held.holder.0,
        })
    }
}

impl Serialize for ReviewTaskStateWire {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Open => "open".serialize(serializer),
            Self::Decided => "decided".serialize(serializer),
            Self::Held { holder } => {
                #[derive(Serialize)]
                struct Held<'a> {
                    holder: &'a IssuerPrincipalWire,
                }
                #[derive(Serialize)]
                struct State<'a> {
                    held: Held<'a>,
                }
                State {
                    held: Held { holder },
                }
                .serialize(serializer)
            }
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewDecisionReceiptWire {
    policy: PolicyBindingWire,
    decision: registry_casework_core::ReviewDecisionType,
    outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    outcome_label: Option<String>,
    decided_at: chrono::DateTime<chrono::Utc>,
}

response_wire!(ReviewTaskWire => registry_casework_core::ReviewTask {
    subject: ResponseObject<SubjectBindingWire>,
    requester_reference: String,
    #[serde(default)] title: Option<String>,
    received_at: chrono::DateTime<chrono::Utc>,
    #[serde(default)] first_submitted_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(deserialize_with = "required_nullable")] deadline_at: Option<chrono::DateTime<chrono::Utc>>,
    created_at: chrono::DateTime<chrono::Utc>,
    #[serde(default)] display_reference: Option<String>,
    task_id: uuid::Uuid,
    request_id: uuid::Uuid,
    stage_index: u16,
    stage_id: String,
    queue: String,
    revision: i64,
    eligible_profiles: Vec<String>,
    state: ReviewTaskStateWire,
    held_by_caller: bool,
    #[serde(default)] staffing_diagnostic: Option<registry_casework_core::StaffingDiagnostic>,
    #[serde(default)] decided_by_caller: Option<bool>,
    #[serde(default)] decision_receipt: Option<ReviewDecisionReceiptWire>,
    #[serde(default, deserialize_with = "deserialize_optional_string_enum")] marker: Option<registry_casework_core::ReviewTaskMarker>,
    #[serde(default)] unread_messages: Option<u32>,
});

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewAskWire {
    ask_id: uuid::Uuid,
    request_id: uuid::Uuid,
    subject: ResponseObject<SubjectBindingWire>,
    text: String,
    wants: ReviewAskWantsWire,
    asked_at: chrono::DateTime<chrono::Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    due_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(deserialize_with = "deserialize_string_enum")]
    state: registry_casework_core::ReviewAskState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    answered_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    closed_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ReviewTaskAskedWire {
    task: ResponseObject<ReviewTaskWire>,
    ask: ResponseObject<ReviewAskWire>,
}

impl ClientResponse for registry_casework_core::ReviewTaskAsked {
    type Wire = Validated<Self, ResponseObject<ReviewTaskAskedWire>>;

    fn from_wire(wire: Self::Wire) -> Self {
        wire.into_inner()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewAnswerDownloadWire {
    #[serde(deserialize_with = "download_method")]
    method: String,
    #[serde(deserialize_with = "download_identifier")]
    operation: String,
    #[serde(deserialize_with = "download_identifier")]
    access_profile: String,
    #[serde(deserialize_with = "download_path")]
    path: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewAnswerDocumentWire {
    id: String,
    #[serde(deserialize_with = "document_sha256")]
    sha256: String,
    content_type: String,
    byte_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    verification_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    download: Option<ResponseObject<ReviewAnswerDownloadWire>>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewContextAnswerWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    documents: Vec<ResponseObject<ReviewAnswerDocumentWire>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    form_entries: Vec<ResponseObject<ReviewAnswerFormEntryWire>>,
    answered_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewAnswerFormEntryWire {
    id: uuid::Uuid,
    added_at: chrono::DateTime<chrono::Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    input: Option<serde_json::Map<String, Value>>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    contract_changed: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewContextAskWire {
    ask_id: uuid::Uuid,
    task_id: uuid::Uuid,
    text: String,
    wants: ReviewAskWantsWire,
    asked_at: chrono::DateTime<chrono::Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    due_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(deserialize_with = "deserialize_string_enum")]
    state: registry_casework_core::ReviewAskState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    answered_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    answer: Option<ResponseObject<ReviewContextAnswerWire>>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ReviewTaskPageWire {
    items: Vec<ReviewTaskWire>,
    #[serde(default)]
    next_cursor: Option<uuid::Uuid>,
    status: registry_casework_core::PageStatus,
}

impl ClientResponse for registry_casework_core::ReviewTaskPage {
    type Wire = Validated<Self, ReviewTaskPageWire>;

    fn from_wire(wire: Self::Wire) -> Self {
        wire.into_inner()
    }
}

impl ClientResponse for Option<registry_casework_core::ReviewTask> {
    type Wire = Option<Validated<registry_casework_core::ReviewTask, ReviewTaskWire>>;

    fn from_wire(wire: Self::Wire) -> Self {
        wire.map(Validated::into_inner)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct OwnReviewDecisionWire {
    task_id: uuid::Uuid,
    request_id: uuid::Uuid,
    queue: String,
    requester_reference: String,
    #[serde(default)]
    title: Option<String>,
    decision_receipt: ReviewDecisionReceiptWire,
    #[serde(
        default,
        deserialize_with = "deserialize_present_value",
        skip_serializing_if = "Option::is_none"
    )]
    private_reason: Option<Value>,
    #[serde(
        default,
        deserialize_with = "deserialize_present_value",
        skip_serializing_if = "Option::is_none"
    )]
    result_digest: Option<Value>,
}

fn deserialize_present_value<'de, D>(deserializer: D) -> Result<Option<Value>, D::Error>
where
    D: Deserializer<'de>,
{
    Value::deserialize(deserializer).map(Some)
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OwnReviewDecisionPageWire {
    items: Vec<OwnReviewDecisionWire>,
    #[serde(default)]
    next_cursor: Option<uuid::Uuid>,
    status: registry_casework_core::PageStatus,
}

impl ClientResponse for registry_casework_core::OwnReviewDecisionPage {
    type Wire = Validated<Self, OwnReviewDecisionPageWire>;

    fn from_wire(wire: Self::Wire) -> Self {
        wire.into_inner()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct SupervisoryReviewTaskWire {
    task_id: uuid::Uuid,
    request_id: uuid::Uuid,
    queue: String,
    revision: i64,
    state: registry_casework_core::SupervisoryReviewTaskState,
    #[serde(default)]
    staffing_diagnostic: Option<registry_casework_core::StaffingDiagnostic>,
    #[serde(default)]
    accountability_event_id: Option<uuid::Uuid>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SupervisoryReviewTaskPageWire {
    items: Vec<SupervisoryReviewTaskWire>,
    #[serde(default)]
    next_cursor: Option<uuid::Uuid>,
    status: registry_casework_core::PageStatus,
}

impl ClientResponse for registry_casework_core::SupervisoryReviewTaskPage {
    type Wire = Validated<Self, SupervisoryReviewTaskPageWire>;

    fn from_wire(wire: Self::Wire) -> Self {
        wire.into_inner()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DirectoryTargetPageWire {
    items: Vec<DirectoryMemberWire>,
    #[serde(default)]
    next_cursor: Option<String>,
    status: registry_casework_core::PageStatus,
}

impl ClientResponse for registry_casework_core::DirectoryTargetPage {
    type Wire = Validated<Self, DirectoryTargetPageWire>;

    fn from_wire(wire: Self::Wire) -> Self {
        wire.into_inner()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(
    tag = "scope",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
enum ReviewClockCorrelationWire {
    Subject {
        source: String,
        subject_type: String,
        id: String,
    },
    Activity {
        task_id: uuid::Uuid,
        stage_id: String,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ReviewClockOccurrenceWire {
    clock_occurrence_id: uuid::Uuid,
    clock_id: String,
    request_id: uuid::Uuid,
    correlation: ReviewClockCorrelationWire,
    state: registry_casework_core::ReviewClockState,
    policy_digest: registry_casework_core::ContentDigest,
    anchor_at: chrono::DateTime<chrono::Utc>,
    #[serde(default)]
    due_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    at_risk_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    completed_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl ClientResponse for Vec<registry_casework_core::ReviewClockOccurrence> {
    type Wire = Validated<Self, Vec<ReviewClockOccurrenceWire>>;

    fn from_wire(wire: Self::Wire) -> Self {
        wire.into_inner()
    }
}

response_wire!(ReviewAccountabilityRecordWire => registry_casework_core::ReviewAccountabilityRecord {
    event_id: uuid::Uuid,
    request_id: uuid::Uuid,
    task_id: uuid::Uuid,
    actor_ref: String,
    actor: IssuerPrincipalWire,
    profile_id: String,
    decision: String,
    #[serde(default)] decision_receipt: Option<ReviewDecisionReceiptWire>,
    #[serde(default)] private_reason: Option<String>,
    #[serde(default)] result_digest: Option<String>,
    occurred_at: chrono::DateTime<chrono::Utc>,
    retained_until: chrono::DateTime<chrono::Utc>,
});

response_wire!(HolidaySetDocumentWire => registry_casework_core::HolidaySetDocument {
    holiday_set: String,
    revision: u64,
    dates: Vec<String>,
});

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewCaseloadTaskWire {
    task_id: uuid::Uuid,
    revision: i64,
}

response_wire!(ReviewCaseloadPreviewWire => registry_casework_core::ReviewCaseloadPreview {
    preview_id: uuid::Uuid,
    directory_revision: i64,
    tasks: Vec<ReviewCaseloadTaskWire>,
    expires_at: chrono::DateTime<chrono::Utc>,
});

response_wire!(ReviewCaseloadResultWire => registry_casework_core::ReviewCaseloadResult {
    moved: Vec<ReviewCaseloadTaskWire>,
});

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewClockRecomputeTaskWire {
    task_id: uuid::Uuid,
    revision: i64,
    deadline_at: Option<chrono::DateTime<chrono::Utc>>,
}

response_wire!(ReviewClockRecomputePreviewWire => registry_casework_core::ReviewClockRecomputePreview {
    preview_id: uuid::Uuid,
    directory_revision: i64,
    tasks: Vec<ReviewClockRecomputeTaskWire>,
    expires_at: chrono::DateTime<chrono::Utc>,
});

response_wire!(ReviewClockRecomputeResultWire => registry_casework_core::ReviewClockRecomputeResult {
    tasks: Vec<ReviewClockRecomputeTaskWire>,
});

// Decode the original governed object through the closed core type. Shape
// checks inspect the original JSON without projecting any digest-covered data.
#[derive(Serialize)]
#[serde(transparent)]
pub(crate) struct GovernedClosure(ReviewPolicyClosure);

// These members can lose their original shape when the closed core supplies
// defaults or omits default values on serialization.
#[derive(Deserialize)]
struct GovernedInboxShape {
    #[serde(rename = "defaultPageSize")]
    _default_page_size: usize,
    #[serde(rename = "maximumCandidateScan")]
    _maximum_candidate_scan: usize,
    #[serde(rename = "maximumSourceReads")]
    _maximum_source_reads: usize,
    #[serde(rename = "maximumConcurrentSourceReads")]
    _maximum_concurrent_source_reads: usize,
    #[serde(rename = "pageDeadlineMilliseconds")]
    _page_deadline_milliseconds: u64,
}

#[derive(Deserialize)]
struct GovernedTemplateShape {
    #[serde(
        rename = "authorizationMode",
        default,
        deserialize_with = "deserialize_string_enum"
    )]
    _authorization_mode: registry_casework_core::TaskAuthorizationMode,
}

#[derive(Deserialize)]
struct GovernedDependenciesShape {
    // Policies frozen since the second closure form do not carry it.
    #[serde(rename = "inbox", default)]
    _inbox: Option<ResponseObject<GovernedInboxShape>>,
    #[serde(rename = "contextProvider", deserialize_with = "required_nullable")]
    _context_provider: Option<ResponseObject<registry_casework_core::ReviewContextProviderPolicy>>,
    #[serde(rename = "clocks")]
    _clocks: Vec<ResponseObject<ClockPolicyWire>>,
    #[serde(rename = "taskTemplates")]
    _task_templates: Vec<ResponseObject<GovernedTemplateShape>>,
}

impl<'de> Deserialize<'de> for GovernedClosure {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct ClosureShape {
            #[serde(rename = "dependencies")]
            _dependencies: ResponseObject<GovernedDependenciesShape>,
            #[serde(rename = "identity")]
            _identity: ResponseObject<registry_casework_core::ReviewPolicyIdentity>,
            #[serde(rename = "stages")]
            _stages: Vec<ResponseObject<ReviewStagePolicyWire>>,
            #[serde(
                rename = "resubmission",
                default,
                deserialize_with = "deserialize_string_enum"
            )]
            _resubmission: registry_casework_core::ReviewResubmissionPolicy,
        }

        let value = Value::Object(serde_json::Map::deserialize(deserializer)?);
        ClosureShape::deserialize(&value).map_err(serde::de::Error::custom)?;
        let closure = ReviewPolicyClosure::deserialize(&value).map_err(serde::de::Error::custom)?;
        let named = serde_json::to_value(&closure).map_err(serde::de::Error::custom)?;
        if !governed_shapes_match(&value, &named) {
            return Err(serde::de::Error::custom(
                "invalid governed policy response shape",
            ));
        }
        Ok(Self(closure))
    }
}

// Compare JSON kinds to the closed core contract across dependency objects
// and enum fields. Optional members omitted by serialization keep the core's
// omission rules. Neither the comparison nor the stage precheck supplies
// values to the digest-bearing closure.
fn governed_shapes_match(received: &Value, named: &Value) -> bool {
    match (received, named) {
        (Value::Object(received), Value::Object(named)) => received.iter().all(|(key, value)| {
            named
                .get(key)
                .is_none_or(|named| governed_shapes_match(value, named))
        }),
        (Value::Array(received), Value::Array(named)) => {
            received.len() == named.len()
                && received
                    .iter()
                    .zip(named)
                    .all(|(value, named)| governed_shapes_match(value, named))
        }
        _ => std::mem::discriminant(received) == std::mem::discriminant(named),
    }
}

impl ClientResponse for ReviewPolicyClosure {
    type Wire = GovernedClosure;

    fn from_wire(wire: Self::Wire) -> Self {
        wire.0
    }
}

impl ClientResponse for Vec<ReviewPolicyClosure> {
    type Wire = Vec<GovernedClosure>;

    fn from_wire(wire: Self::Wire) -> Self {
        wire.into_iter().map(|closure| closure.0).collect()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewSourceProjectionWire {
    binding: SubjectBindingWire,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    display_reference: Option<String>,
    #[serde(default)]
    display: BTreeMap<String, Value>,
}

#[derive(Deserialize, Serialize)]
#[serde(
    tag = "mode",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
enum ReviewTaskContextDataWire {
    Submitted {
        snapshot: Value,
    },
    CurrentSource {
        reference: String,
        binding_status: registry_casework_core::ReviewSourceBindingStatus,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        projection: Option<ReviewSourceProjectionWire>,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ReviewTaskContextWire {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    findings: BTreeMap<String, Vec<registry_casework_core::ReviewFinding>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signed_form: Option<registry_casework_core::SignedReviewForm>,
    task_id: uuid::Uuid,
    request_id: uuid::Uuid,
    subject: ResponseObject<SubjectBindingWire>,
    requester_reference: String,
    #[serde(default)]
    title: Option<String>,
    policy: ResponseObject<PolicyBindingWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    policy_closure: Option<GovernedClosure>,
    #[serde(default)]
    result_constraints: Option<Value>,
    context: ReviewTaskContextDataWire,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    additional_forms: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    asks: Vec<ResponseObject<ReviewContextAskWire>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    messages: Option<Value>,
}

impl ClientResponse for registry_casework_core::ReviewTaskContext {
    type Wire = Validated<Self, ResponseObject<ReviewTaskContextWire>>;

    fn from_wire(wire: Self::Wire) -> Self {
        wire.into_inner()
    }
}

#[cfg(test)]
mod fix_round_tests {
    use super::*;

    #[test]
    fn stage_ask_policy_preserves_known_field_validation() {
        type StageAsks =
            Validated<registry_casework_core::ReviewStageAsksPolicy, ReviewStageAsksPolicyWire>;

        for value in [
            serde_json::json!({"onDue": null}),
            serde_json::json!({"onDue": "future-action"}),
            serde_json::json!({"answerWithin": {"hours": 1, "days": 1}}),
            serde_json::json!({"answerWithin": {"hours": 0}}),
        ] {
            assert!(serde_json::from_value::<StageAsks>(value).is_err());
        }

        let required = serde_json::from_value::<StageAsks>(serde_json::json!({
            "requireAnswerBeforeApproval": true
        }))
        .expect("answer requirement");
        assert!(required.into_inner().require_answer_before_approval);
    }

    #[test]
    fn absent_resubmission_stays_absent_on_the_client_wire() {
        let policy: ReviewPolicyWire = serde_json::from_value(serde_json::json!({
            "id":"review", "version":"1", "purpose":"approval", "context":{"mode":"submitted"},
            "stages":[], "retention":{"terminalRetentionDays":1,"accountabilityRetentionDays":1}, "displaySchema":{}
        })).unwrap();
        assert!(serde_json::to_value(policy)
            .unwrap()
            .get("resubmission")
            .is_none());
    }

    #[test]
    fn correctable_inputs_survive_client_decoding_and_stay_absent_when_empty() {
        let mut value = serde_json::json!({
            "id":"review", "version":"1", "purpose":"approval", "context":{"mode":"submitted"},
            "resubmission":"resume-at-returning-stage",
            "stages":[], "retention":{"terminalRetentionDays":1,"accountabilityRetentionDays":1}, "displaySchema":{}
        });
        let absent: ReviewPolicyWire = serde_json::from_value(value.clone()).unwrap();
        assert!(serde_json::to_value(absent)
            .unwrap()
            .get("correctable")
            .is_none());
        value["correctable"] = serde_json::json!(["place-of-birth"]);
        let named: ReviewPolicyWire = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(
            serde_json::to_value(named).unwrap()["correctable"],
            value["correctable"]
        );
    }

    #[test]
    fn reviewer_ask_due_at_survives_client_decoding() {
        let value = serde_json::json!({"askId":uuid::Uuid::new_v4(), "taskId":uuid::Uuid::new_v4(), "text":"Why?", "wants":[{"kind":"answer"}], "askedAt":"2026-11-27T00:00:00Z", "dueAt":"2026-11-27T01:00:00Z", "state":"open"});
        let wire: ReviewContextAskWire = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(wire).unwrap()["dueAt"], value["dueAt"]);
    }

    #[test]
    fn reviewer_ask_answer_survives_client_decoding() {
        let value = serde_json::json!({"askId":uuid::Uuid::new_v4(), "taskId":uuid::Uuid::new_v4(), "text":"Why?", "wants":[{"kind":"answer"}], "askedAt":"2026-11-27T00:00:00Z", "state":"answered",
            "answeredAt":"2026-11-27T01:00:00Z", "answer":{"text":"Synthetic answer","documents":[],"answeredAt":"2026-11-27T01:00:00Z"}});
        let wire: ReviewContextAskWire = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(
            serde_json::to_value(wire).unwrap()["answer"],
            value["answer"]
        );
    }

    #[test]
    fn review_task_wire_requires_held_by_caller_and_preserves_title() {
        type DecodedTask =
            Validated<registry_casework_core::ReviewTask, ResponseObject<ReviewTaskWire>>;

        let base = serde_json::json!({
            "subject": {
                "source": "registry",
                "type": "record",
                "id": "record-1",
                "version": "1",
                "digest": registry_casework_core::ContentDigest::for_bytes(b"record-1"),
            },
            "requesterReference": "record-1",
            "title": "Verify business licence",
            "deadlineAt": null,
            "receivedAt": "2026-10-14T00:00:00Z",
            "createdAt": "2026-10-14T00:00:00Z",
            "taskId": uuid::Uuid::from_u128(1),
            "requestId": uuid::Uuid::from_u128(2),
            "stageIndex": 0,
            "stageId": "review",
            "queue": "reviews",
            "revision": 3,
            "eligibleProfiles": ["staff"],
            "state": {"held": {"holder": {"issuer": "https://issuer.example.test", "subject": "staff-1"}}},
        });

        assert!(
            serde_json::from_value::<DecodedTask>(base.clone()).is_err(),
            "missing heldByCaller must fail decode"
        );

        for expected_held in [true, false] {
            let mut valid = base.clone();
            valid["heldByCaller"] = serde_json::json!(expected_held);
            let decoded = serde_json::from_value::<DecodedTask>(valid)
                .expect("valid task with explicit heldByCaller")
                .into_inner();
            assert_eq!(decoded.held_by_caller, expected_held);
            assert_eq!(decoded.title.as_deref(), Some("Verify business licence"));
        }

        let mut without_title = base;
        without_title.as_object_mut().unwrap().remove("title");
        without_title["heldByCaller"] = serde_json::json!(false);
        let decoded = serde_json::from_value::<DecodedTask>(without_title)
            .expect("title remains optional on ReviewTaskWire")
            .into_inner();
        assert!(!decoded.held_by_caller);
        assert!(decoded.title.is_none());
    }
}

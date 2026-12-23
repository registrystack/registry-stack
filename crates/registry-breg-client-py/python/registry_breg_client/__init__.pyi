from typing import Any, Final, Literal, NotRequired, Sequence, TypedDict

JsonScalar = str | int | float | bool | None
JsonValue = JsonScalar | list["JsonValue"] | tuple["JsonValue", ...] | dict[str, "JsonValue"]
RecordFormat = Literal["json", "json-ld"]
STATISTICS_TOTAL_TABLE: Final[Literal["_total"]]
StatisticsFormat = Literal["json", "csv"]
StatisticsReleaseStatus = Literal["provisional", "final"]
StatisticsReleaseSelection = Literal["any", "final"]
StatisticsOperation = Literal[
    "read-live", "read-exact", "read-released-series", "read-latest-release",
    "read-release-version",
]
# One statistics read with an optional table and cell selection, keyed as the
# batch item wire carries it (`from` is a keyword, hence the functional form).
StatisticsRead = TypedDict("StatisticsRead", {
    "dataset": str,
    "operation": StatisticsOperation,
    "accessProfile": NotRequired[str | None],
    "definitionDigest": NotRequired[str | None],
    "from": NotRequired[str | None],
    "to": NotRequired[str | None],
    "status": NotRequired[Literal["final"] | None],
    "period": NotRequired[str | None],
    "version": NotRequired[int | None],
    "table": NotRequired[str | None],
    "measure": NotRequired[list[str]],
    "dimension": NotRequired[dict[str, list[str]]],
})
StatisticsWithdrawalReason = Literal["computation-error", "source-data-error", "disclosure-risk"]
GeoJsonPosition = list[float | int]

class GeoJsonPoint(TypedDict):
    type: Literal["Point"]
    coordinates: GeoJsonPosition

class GeoJsonPolygon(TypedDict):
    type: Literal["Polygon"]
    coordinates: list[list[GeoJsonPosition]]

class GeoJsonMultiPolygon(TypedDict):
    type: Literal["MultiPolygon"]
    coordinates: list[list[list[GeoJsonPosition]]]

GeoJsonGeometry = GeoJsonPoint | GeoJsonPolygon | GeoJsonMultiPolygon

class GeoJsonFeatureRegistry(TypedDict):
    revision: int

class GeoJsonFeature(TypedDict):
    type: Literal["Feature"]
    id: str
    geometry: GeoJsonGeometry | None
    properties: dict[str, JsonValue]
    registry: GeoJsonFeatureRegistry

class GeoJsonPageInfo(TypedDict):
    nextCursor: str | None

class GeoJsonCollectionRegistry(TypedDict):
    pageInfo: GeoJsonPageInfo
    count: NotRequired[int]

class GeoJsonFeatureCollection(TypedDict):
    type: Literal["FeatureCollection"]
    features: list[GeoJsonFeature]
    numberReturned: int
    registry: GeoJsonCollectionRegistry

class GeoJsonCompleteOutcome(TypedDict):
    kind: Literal["complete"]
    value: GeoJsonFeature
    trace_id: str
    etag: str | None
    location: str | None

class GeoJsonPageOutcome(TypedDict):
    kind: Literal["complete"]
    value: GeoJsonFeatureCollection
    continuation: dict[str, JsonValue] | None
    trace_id: str
    etag: str | None

class BRegStatisticalDimensionDescriptor(TypedDict):
    field: str
    vocabulary: str
    codes: Sequence[str]
    codeLabels: NotRequired[dict[str, str]]

class BRegStatisticalDisplay(TypedDict, total=False):
    label: str
    description: str

class _BRegStatisticalMeasureBase(TypedDict):
    id: str
    display: NotRequired[BRegStatisticalDisplay]

class _BRegStatisticalCount(_BRegStatisticalMeasureBase):
    type: Literal["count"]

class _BRegStatisticalDistinctCount(_BRegStatisticalMeasureBase):
    type: Literal["distinct-count"]
    field: str

class _BRegStatisticalSum(_BRegStatisticalMeasureBase):
    type: Literal["sum"]
    field: str
    scale: int

class _BRegStatisticalMean(_BRegStatisticalMeasureBase):
    type: Literal["mean"]
    field: str
    scale: int

class _BRegStatisticalRatio(_BRegStatisticalMeasureBase):
    type: Literal["ratio"]
    numerator: str
    denominator: str
    scale: int

class _BRegStatisticalPercentile(_BRegStatisticalMeasureBase):
    type: Literal["percentile"]
    field: str
    percentile: int
    scale: int

BRegStatisticalMeasureDescriptor = (
    _BRegStatisticalCount
    | _BRegStatisticalDistinctCount
    | _BRegStatisticalSum
    | _BRegStatisticalMean
    | _BRegStatisticalRatio
    | _BRegStatisticalPercentile
)

class _BRegStatisticalContributorEachRecord(TypedDict):
    type: Literal["each-record"]

class _BRegStatisticalContributorField(TypedDict):
    type: Literal["field"]
    field: str

BRegStatisticalContributor = (
    _BRegStatisticalContributorEachRecord
    | _BRegStatisticalContributorField
)

class _BRegStatisticalDisclosureProtected(TypedDict):
    method: Literal["minimum-count-and-rounding"]
    contributor: BRegStatisticalContributor

class _BRegStatisticalDisclosureExact(TypedDict):
    method: Literal["exact-public-values"]

BRegStatisticalDisclosure = (
    _BRegStatisticalDisclosureProtected
    | _BRegStatisticalDisclosureExact
)

class BRegStatisticalDatasetDescriptor(TypedDict):
    id: str
    unitType: str
    periodKind: Literal["flow", "stock"]
    granularity: Literal["day", "month", "quarter", "year"]
    firstPeriod: str
    dimensions: Sequence[BRegStatisticalDimensionDescriptor]
    disclosure: BRegStatisticalDisclosure
    measures: NotRequired[Sequence[BRegStatisticalMeasureDescriptor]]
    display: NotRequired[BRegStatisticalDisplay]
    definitionDigest: str
    operations: Sequence[Literal[
        "read-live",
        "read-exact",
        "list-releases",
        "list-release-definitions",
        "read-released-series",
        "read-latest-release",
        "read-release-version",
        "publish-release",
        "withdraw-release",
    ]]

class ExchangeContext(TypedDict):
    issuer: str
    subject: str
    audience: str
    generation: str
    deadline_seconds: int
    grant_id: NotRequired[str | None]

class ExchangeKeyClient(TypedDict):
    token_endpoint: str
    client_id: str
    client_key: dict[str, JsonValue]
    resource: str
    scopes: Sequence[str]
    # The authorization server's issuer identifier, exactly as its metadata
    # publishes it: the client assertion's only audience (RFC 10070 section 4).
    audience: str
    assertion_lifetime_seconds: NotRequired[int | None]
    refresh_margin_seconds: NotRequired[int | None]
    attempt_timeout_seconds: NotRequired[float | None]
    connect_timeout_seconds: NotRequired[float | None]
    user_agent: NotRequired[str | None]
    trusted_root_certificates: NotRequired[str | None]

class FirstPartyExchangeSource(TypedDict):
    key: dict[str, JsonValue]
    attributes: dict[str, JsonValue]

class RemoteExchangeSource(TypedDict):
    endpoint: str
    bootstrap: ExchangeKeyClient
    bootstrap_resource: str
    bootstrap_scope: str
    attempt_timeout_seconds: NotRequired[float | None]
    connect_timeout_seconds: NotRequired[float | None]
    user_agent: NotRequired[str | None]
    trusted_root_certificates: NotRequired[str | None]

class FirstPartyExchangeConfig(TypedDict):
    client: ExchangeKeyClient
    context: ExchangeContext
    first_party: FirstPartyExchangeSource

class RemoteExchangeConfig(TypedDict):
    client: ExchangeKeyClient
    context: ExchangeContext
    remote: RemoteExchangeSource

ExchangeAuthorization = TypedDict("ExchangeAuthorization", {"exchange": FirstPartyExchangeConfig | RemoteExchangeConfig})

class BRegCompareConstraintViolation(TypedDict):
    recordType: str
    constraintId: str
    constraintKind: Literal["compare"]
    left: str
    right: str

class BRegFieldConstraintViolation(TypedDict):
    recordType: str
    constraintId: str
    constraintKind: Literal["int-range", "vocabulary"]
    field: str

BRegConstraintViolation = BRegCompareConstraintViolation | BRegFieldConstraintViolation

class BRegFieldRuleConstraint(TypedDict):
    recordType: str
    constraintId: str
    field: NotRequired[str]
    left: NotRequired[str]
    right: NotRequired[str]

class BaseRegistryClientError(Exception):
    kind: str
    code: str | None
    problem_type: str | None
    refusal_code: str | None
    reason_code: str | None
    guard_reason: str | None
    field_path: str | None
    constraint: BRegConstraintViolation | None
    rule: str | None
    field_rule_constraint: BRegFieldRuleConstraint | None
    status: int | None
    trace_id: str | None
    transport_kind: str | None
    token_kind: str | None
    # Whether the request may have taken effect although this error was
    # raised: a timeout or broken exchange after sending, an unusable answer,
    # or a 5xx other than action.handler-failed and
    # statistical-dataset.domain-violation, which the engine returns only with
    # the attempt rolled back. When True, recover a keyed mutation by sending
    # it again under the same idempotency key; a new key could apply it twice.
    # False for a configuration or request defect, a credential the token
    # provider could not supply, a connection never established, and every
    # 4xx refusal. It is False for 410 idempotency.expired too, but there an
    # earlier attempt under the key committed and only its held response is
    # gone: read the resource before choosing a new key.
    outcome_unknown: bool

class BRegCreateBinding: ...
class BRegPatchBinding: ...
class BRegActionBinding: ...
class BRegTombstoneBinding: ...
class BRegBatchBinding: ...

class BRegBatchRecord(TypedDict):
    recordId: str
    revisionId: str  # Exact decimal string.
    domainData: dict[str, JsonValue]

class BRegBatchResult(TypedDict):
    operation: Literal["create", "patch"]
    record: BRegBatchRecord
    etag: str

class BRegBatchReceipt(TypedDict):
    snapshot: str
    results: list[BRegBatchResult]

class BRegIngestionChunkReceipt(TypedDict):
    chunkIndex: int
    digest: str
    replayed: bool
    erased: Literal[False]
    batch: BRegBatchReceipt

class BRegIngestionChunkSubmission(TypedDict):
    run: dict[str, Any]
    receipt: BRegIngestionChunkReceipt

class _CompleteOutcomeMetadata(TypedDict):
    kind: Literal["complete"]
    trace_id: str
    etag: str | None
    location: str | None

class BRegBatchCompleteOutcome(_CompleteOutcomeMetadata):
    value: BRegBatchReceipt

class BRegIngestionChunkSubmissionOutcome(_CompleteOutcomeMetadata):
    value: BRegIngestionChunkSubmission

class BRegIngestionChunkReceiptOutcome(_CompleteOutcomeMetadata):
    value: BRegIngestionChunkReceipt

IngestionRunStatus = Literal["open", "complete", "cancelled", "blocked"]

class BRegIngestionChunk:
    @property
    def chunk_index(self) -> int: ...
    @property
    def item_count(self) -> int: ...
    @property
    def digest(self) -> str: ...
    @property
    def prefix_digest(self) -> str: ...

class BRegIngestionPrefixDigest:
    """Absorbs raw source bytes; the empty-input digest is
    e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855."""

    def __init__(self) -> None: ...
    def update(self, data: bytes) -> None: ...
    def digest(self) -> str: ...

def encode_ingestion_chunk(
    chunk_index: int,
    items: Sequence[dict[str, JsonValue]],
    prefix_digest: str,
) -> BRegIngestionChunk: ...

HookVerificationRefusalCode = Literal[
    "missing-header",
    "duplicate-header",
    "invalid-content-type",
    "invalid-id",
    "invalid-timestamp",
    "stale-delivery",
    "malformed-signature",
    "unsupported-version",
    "signature-mismatch",
    "body-too-large",
    "invalid-key",
    "invalid-envelope",
    "id-mismatch",
]

class VerifiedHookDelivery(TypedDict):
    id: str
    timestamp: int
    source: str
    type: str
    time: str
    dataschema: str
    body: bytes

def verify_hook_delivery(
    *,
    headers: Sequence[tuple[str, str]],
    body: bytes,
    key: bytes,
    previous_key: bytes | None = None,
    max_skew_seconds: int | None = None,
    caller_enforced_freshness: bool | None = None,
) -> VerifiedHookDelivery:
    """Authenticate one exact Base Registry Engine Standard Webhooks delivery.
    The delivery time must be within 300 seconds of the receiver clock unless
    `max_skew_seconds` (1 to 3600) names another window or
    `caller_enforced_freshness` leaves the bound to the caller. A time outside
    the window raises code `stale-delivery`. Deduplicate before acting on the body."""
    ...

def event_record_view(arguments: dict[str, JsonValue]) -> dict[str, JsonValue]:
    """Project one record revision into the event record view.

    `arguments` carries `registryRevision`, `recordType`, `descriptor`, `record`
    and the optional `creationRevision`, `actionReceipts` and
    `proposalApplications`. Refusal raises `BaseRegistryClientError` with kind
    `event-record` and one of the codes `not-an-event-record`, `unsupported-version`,
    `malformed-descriptor`, `wrong-record-evidence`, `revision-mismatch`,
    `incompatible-metadata` or `invalid-input`."""
    ...

class BRegActionTargetConditions:
    @property
    def document(self) -> dict[str, JsonValue]: ...
    @property
    def trace_id(self) -> str: ...

BRegAvailabilityStage = Literal[
    "authority",
    "guards",
    "input-rules",
    "plan",
    "record-rules",
    "write-boundary",
    "uniqueness",
    "identifiers",
    "attachments",
    "evidence",
]

BRegNotCheckedReason = Literal[
    "dry-run",
    "external-call",
    "earlier-refusal",
    "not-disclosed",
    "input-required",
]

BRegActionAvailabilityReason = Literal[
    "guard-not-satisfied",
    "input-rule-failed",
    "plan-refused",
    "record-rule-failed",
    "outside-boundary",
    "input-required",
    "not-disclosed",
    "external-call",
    "dry-run",
]

class BRegActionAvailability(TypedDict):
    available: bool | None
    reason: NotRequired[BRegActionAvailabilityReason]
    code: NotRequired[str]
    label: NotRequired[str]
    observedRevision: int | None
    checked: list[BRegAvailabilityStage]
    notChecked: dict[BRegAvailabilityStage, BRegNotCheckedReason]
    missingInputs: NotRequired[list[str]]

class BRegActionAvailabilityOutcome(TypedDict):
    kind: Literal["complete"]
    value: BRegActionAvailability
    trace_id: str
    etag: str | None
    location: str | None

class BRegPreparedCreate:
    @staticmethod
    def from_bytes(value: bytes) -> BRegPreparedCreate: ...
    def to_bytes(self) -> bytes: ...


class BRegPreparedAction:
    @staticmethod
    def from_bytes(value: bytes) -> BRegPreparedAction: ...
    def to_bytes(self) -> bytes: ...

class BRegRecoveredCreate: ...
class BRegRecoveredAction: ...

class BRegProposalActionDescriptor(TypedDict):
    action_id: str
    access_profile: str
    party: Literal['owner', 'subject'] | None
    operations: Sequence[str]
    readable_inputs: Sequence[str]
    writable_inputs: Sequence[str] | None
    readable_context_fields: Sequence[str]

BRegProposalMessage = TypedDict('BRegProposalMessage', {
    'id': str, 'from': Literal['party', 'official'],
    'partyRole': NotRequired[Literal['owner', 'subject']],
    'mine': bool, 'sentAt': str, 'text': NotRequired[str],
})
class BRegProposalMessagePage(TypedDict):
    items: list[BRegProposalMessage]
    nextCursor: NotRequired[str]
    links: dict[Literal["message", "markRead", "list"], dict[str, JsonValue]]
class BRegMessagePageOutcome(TypedDict):
    kind: Literal['complete']
    value: BRegProposalMessagePage
    trace_id: str

class BRegProposalReviewDocument(TypedDict):
    id: str
    actionId: str
    actionRevision: str
    submissionVersion: int
    revision: int
    effectDigest: str
    subject: dict[str, JsonValue]
    context: dict[str, JsonValue]
    reviewable: bool
    requestId: NotRequired[str]
    progressCode: NotRequired[str]
    handoff: NotRequired[dict[str, JsonValue]]
    authority: NotRequired[str]
    policy: NotRequired[dict[str, JsonValue]]
    result: NotRequired[dict[str, JsonValue]]

class BRegProposalMessageThread(TypedDict):
    count: int
    unread: int
    readerSide: NotRequired[Literal["party", "official"]]
    lastSentAt: NotRequired[str]
    items: NotRequired[list[BRegProposalMessage]]
    links: NotRequired[dict[Literal["message", "markRead", "list"], dict[str, JsonValue]]]

class BRegProposalMessageDocument(TypedDict):
    id: str
    actionId: str
    actionRevision: str
    submissionVersion: int
    revision: int
    state: Literal["draft", "submitted", "cancelled", "applied", "rejected"]
    links: dict[str, JsonValue]
    messages: BRegProposalMessageThread

BRegReviewMessageValue = BRegProposalMessageDocument | BRegProposalReviewDocument | BRegProposalMessageThread

class BRegReviewMessageOutcome(TypedDict):
    kind: Literal["complete"]
    value: BRegReviewMessageValue
    trace_id: str
    etag: str | None
    location: str | None

class BRegReviewMarkReadOutcome(TypedDict):
    kind: Literal["complete"]
    value: BRegReviewMessageValue | None
    trace_id: str
    etag: str | None
    location: str | None

class BRegProposalReviewCompleteOutcome(TypedDict):
    kind: Literal["complete"]
    value: BRegProposalReviewDocument
    trace_id: str
    etag: str | None
    location: str | None

class BRegProposalSubmitGuard(TypedDict):
    id: str
    kind: str
    basis: str
    label: str
    sourceLabel: str

class BRegProposalAutomaticRetry(TypedDict):
    scheduled: bool
    attempts: int
    maximumAttempts: int

class _BRegProposalApplicationProgress(TypedDict):
    state: Literal["awaiting-review", "pending", "applying", "blocked", "applied", "cancelled", "rejected"]
    reason: NotRequired[Literal["package-changed", "dependency-outage", "evidence-not-accepted", "lease-expired",
                                "application-refused", "target-outside-party", "transfer-refused",
                                "attempts-exhausted", "identifier-exhausted"]]
    recovery: NotRequired[Literal["retry", "rebase", "revise", "cancel", "correct-input"]]
    automaticRetry: NotRequired[BRegProposalAutomaticRetry]

class BRegProposalApplicationStatus(_BRegProposalApplicationProgress):
    mode: Literal["automatic", "manual"]

class BRegProposalSubmissionApplication(_BRegProposalApplicationProgress):
    mode: NotRequired[Literal["automatic", "manual"]]
    applicationId: NotRequired[str]
    appliedBy: NotRequired[str]
    appliedAt: NotRequired[str]

class BRegProposalSubmission(TypedDict):
    id: str
    actionId: str
    actingFor: NotRequired[str]
    submissionVersion: int
    current: bool
    effectDigest: str
    review: dict[str, JsonValue] | None
    application: BRegProposalSubmissionApplication | None
    decision: NotRequired[dict[str, JsonValue]]
    handoffRefusal: NotRequired[dict[str, JsonValue]]
    submitGuards: NotRequired[list[BRegProposalSubmitGuard]]

class BRegProposalSubmissionOutcome(TypedDict):
    kind: Literal["complete"]
    value: BRegProposalSubmission
    trace_id: str
    etag: str | None
    location: str | None

class BRegMetadata:
    def event_record_descriptor(self, record_type: str) -> dict[str, JsonValue]:
        """The event record descriptor declared for a record type."""
        ...
    @property
    def proposal_actions(self) -> Sequence[BRegProposalActionDescriptor]: ...
    def select_proposal_get(self, profile: str) -> BRegProposalGetBinding: ...
    def select_proposal_review_context(self, profile: str, action: str) -> BRegProposalReviewBinding: ...
    def select_proposal_review_status(self, profile: str, action: str) -> BRegProposalReviewBinding: ...
    def select_proposals(self, profile: str) -> BRegProposalCollection: ...
    @property
    def operations(self) -> Sequence[dict[str, JsonValue]]:
        """Operation request projections include allow_create and allow_patch as bool | None."""
        ...
    @property
    def action_metadata(self) -> JsonValue | None: ...
    @property
    def statistical_datasets(self) -> Sequence[BRegStatisticalDatasetDescriptor] | None:
        """Validated caller-filtered inert descriptions. They never grant entity authority."""
        ...
    @property
    def actions(self) -> Sequence[dict[str, JsonValue]]:
        """Action projections include review and application as str | None.

        A Proposal Action serves review as 'none' or 'required' and application
        as 'manual' or 'automatic'. None means an immediate Action or a server
        that predates them; a future value is kept as served.
        """
        ...
    @property
    def registry_identifier(self) -> str: ...
    @property
    def registry_version(self) -> str: ...
    @property
    def registry_revision(self) -> str: ...
    @property
    def trace_id(self) -> str: ...
    @property
    def etag(self) -> str | None: ...
    def select_create(self, operation_identifier: str, expected_profile: str) -> BRegCreateBinding: ...
    def select_patch(self, operation_identifier: str, expected_profile: str) -> BRegPatchBinding: ...
    def select_action(
        self, action_identifier: str, expected_profile: str
    ) -> BRegActionBinding: ...
    def select_tombstone(
        self, record_type_identifier: str, expected_profile: str
    ) -> BRegTombstoneBinding: ...
    def select_batch(
        self, record_type_identifier: str, expected_profile: str
    ) -> BRegBatchBinding: ...

class BaseRegistryClient:
    def get_proposal(self, binding: BRegProposalGetBinding, identifier: str) -> BRegProposal: ...
    def start_proposal(self, binding: BRegActionBinding, inputs: dict[str, JsonValue], key: str) -> BRegProposal: ...
    def read_proposal(self, proposal: BRegProposal) -> BRegProposal: ...
    def read_proposal_submission(self, proposal: BRegProposal, version: int) -> BRegProposalSubmissionOutcome: ...
    def list_proposals(self, collection: BRegProposalCollection, query: dict[str, JsonValue]) -> BRegProposalPage: ...
    def prepare_proposal(self, proposal: BRegProposal, operation: BRegProposalTransition, body: dict[str, JsonValue], key: str) -> BRegPreparedProposal: ...
    def recover_proposal(self, proposal: BRegProposal, attempt: BRegPreparedProposal) -> BRegPreparedProposal: ...
    def execute_proposal(self, attempt: BRegPreparedProposal) -> BRegProposal: ...
    def __init__(
        self,
        base_url: str,
        authorization: dict[str, Any] | None = None,
        attempt_timeout_seconds: float | None = None,
        connect_timeout_seconds: float | None = None,
        user_agent: str | None = None,
        maximum_response_bytes: int | None = None,
        trusted_root_certificates: bytes | None = None,
        maximum_mutation_retries: int | None = None,
        refuse_development_peer: bool = False,
    ) -> None: ...
    def health(self) -> dict[str, Any]: ...
    def ready(self) -> dict[str, Any]: ...
    def openapi(self, access_profile: str | None = None) -> dict[str, Any]: ...
    def registry_metadata(self, access_profile: str | None = None) -> dict[str, Any]: ...
    def event_record_creation_revision(
        self,
        record_route: str,
        record_id: str,
        *,
        access_profile: str | None = None,
    ) -> dict[str, str] | None:
        """The first revision of a record as `recordType`, `recordId`, `revision`
        and `createdAt`, or None when the caller may not read it (403 or 404)."""
        ...
    def statistics_live(
        self, dataset: str, *, from_period: str | None = None,
        to_period: str | None = None, access_profile: str | None = None,
        format: StatisticsFormat = "json",
    ) -> dict[str, Any]: ...
    def statistics_exact(
        self, dataset: str, from_period: str, to_period: str,
        *, access_profile: str | None = None, format: StatisticsFormat = "json",
    ) -> dict[str, Any]: ...
    def statistics_releases(
        self, dataset: str, *, limit: int | None = None,
        cursor: str | None = None, access_profile: str | None = None,
        definition_digest: str | None = None,
    ) -> dict[str, Any]: ...
    def statistics_release_definitions(
        self, dataset: str, *, access_profile: str | None = None,
    ) -> dict[str, Any]: ...
    def statistics_latest_release(
        self, dataset: str, period: str, selection: StatisticsReleaseSelection,
        *, access_profile: str | None = None, format: StatisticsFormat = "json",
    ) -> dict[str, Any]: ...
    def statistics_release_version(
        self, dataset: str, period: str, version: int,
        *, access_profile: str | None = None, format: StatisticsFormat = "json",
    ) -> dict[str, Any]: ...
    def statistics_release_series(
        self, dataset: str, from_period: str, to_period: str,
        selection: StatisticsReleaseSelection, *, access_profile: str | None = None,
        format: StatisticsFormat = "json",
    ) -> dict[str, Any]: ...
    def statistics_read(
        self, read: StatisticsRead, *, format: StatisticsFormat = "json",
    ) -> dict[str, Any]: ...
    def statistics_batch_read(self, reads: list[StatisticsRead]) -> dict[str, Any]: ...
    def statistics_publish(
        self, dataset: str, period: str, status: StatisticsReleaseStatus,
        access_profile: str, idempotency_key: str,
    ) -> dict[str, Any]: ...
    def statistics_release_dry_run(
        self, dataset: str, period: str, status: StatisticsReleaseStatus,
        access_profile: str,
    ) -> dict[str, Any]: ...
    def statistics_withdraw(
        self, dataset: str, period: str, version: int,
        reason: StatisticsWithdrawalReason, access_profile: str,
        idempotency_key: str,
    ) -> dict[str, Any]: ...
    def registry_contract(self, access_profile: str | None = None) -> BRegMetadata: ...
    def record_schema(self, record_type_identifier: str, access_profile: str | None = None) -> dict[str, Any]: ...
    def get_record(
        self,
        record_route: str,
        record_id: str,
        *,
        select: Sequence[str] | None = None,
        access_profile: str | None = None,
        format: RecordFormat = "json",
        include_actions: bool = False,
    ) -> dict[str, Any]: ...
    def get_records(
        self,
        record_route: str,
        record_ids: Sequence[str],
        *,
        access_profile: str | None = None,
        access_reason: str | None = None,
    ) -> dict[str, Any]: ...
    def get_geojson_record(
        self,
        record_route: str,
        record_id: str,
        *,
        select: Sequence[str] | None = None,
        access_profile: str | None = None,
    ) -> GeoJsonCompleteOutcome: ...
    def list_geojson_records(
        self,
        record_route: str,
        *,
        limit: int | None = None,
        select: Sequence[str] | None = None,
        access_profile: str | None = None,
        filter: str | None = None,
        orderby: str | None = None,
        count: bool | None = None,
        bbox: tuple[str, str, str, str] | None = None,
    ) -> GeoJsonPageOutcome: ...
    def continue_geojson_list(
        self, continuation: dict[str, JsonValue]
    ) -> GeoJsonPageOutcome: ...
    def record_revisions(
        self,
        record_route: str,
        record_id: str,
        access_profile: str | None = None,
    ) -> dict[str, Any]: ...
    def download_record_attachment(
        self,
        record_route: str,
        record_id: str,
        slot: str,
        access_profile: str | None = None,
    ) -> dict[str, Any]: ...
    def get_record_revision(
        self,
        record_route: str,
        record_id: str,
        revision: int,
        *,
        select: Sequence[str] | None = None,
        access_profile: str | None = None,
        format: RecordFormat = "json",
    ) -> dict[str, Any]: ...
    def list_records(
        self,
        record_route: str,
        *,
        limit: int | None = None,
        select: Sequence[str] | None = None,
        access_profile: str | None = None,
        format: RecordFormat = "json",
        filter: str | None = None,
        orderby: str | None = None,
        count: bool | None = None,
        bbox: tuple[str, str, str, str] | None = None,
        include_actions: bool = False,
        actions: Sequence[str] | None = None,
    ) -> dict[str, Any]: ...
    def list_current_records(
        self,
        record_route: str,
        *,
        limit: int | None = None,
        select: Sequence[str] | None = None,
        access_profile: str | None = None,
        format: RecordFormat = "json",
        filter: str | None = None,
        orderby: str | None = None,
        count: bool | None = None,
    ) -> dict[str, Any]: ...
    def continue_current_list(
        self, continuation: dict[str, JsonValue]
    ) -> dict[str, Any]: ...
    def list_records_as_of(
        self,
        record_route: str,
        as_of: str,
        *,
        limit: int | None = None,
        select: Sequence[str] | None = None,
        access_profile: str | None = None,
        format: RecordFormat = "json",
        filter: str | None = None,
        orderby: str | None = None,
        count: bool | None = None,
    ) -> dict[str, Any]: ...
    def continue_as_of_list(
        self, continuation: dict[str, JsonValue]
    ) -> dict[str, Any]: ...
    def list_snapshot_records(
        self,
        record_route: str,
        *,
        snapshot: str | None = None,
        valid_at: str | None = None,
        limit: int | None = None,
        select: Sequence[str] | None = None,
        access_profile: str | None = None,
        format: RecordFormat = "json",
        filter: str | None = None,
        orderby: str | None = None,
        count: bool | None = None,
    ) -> dict[str, Any]: ...
    def continue_snapshot_list(
        self, continuation: dict[str, JsonValue]
    ) -> dict[str, Any]: ...
    def list_relationship_records(
        self,
        record_route: str,
        record_id: str,
        path_route: str,
        *,
        limit: int | None = None,
        select: Sequence[str] | None = None,
        access_profile: str | None = None,
        format: RecordFormat = "json",
        filter: str | None = None,
        orderby: str | None = None,
        count: bool | None = None,
    ) -> dict[str, Any]: ...
    def continue_relationship_list(
        self, continuation: dict[str, JsonValue]
    ) -> dict[str, Any]: ...
    def continue_list(self, continuation: dict[str, JsonValue]) -> dict[str, Any]: ...
    def lookup_record(
        self,
        record_route: str,
        selector: str,
        values: dict[str, JsonValue] | None = None,
        *,
        select: Sequence[str] | None = None,
        access_profile: str | None = None,
        format: RecordFormat = "json",
    ) -> dict[str, Any]: ...
    def create_record(
        self,
        binding: BRegCreateBinding,
        data: dict[str, JsonValue],
        idempotency_key: str,
        *,
        format: RecordFormat = "json",
    ) -> dict[str, Any]: ...
    def prepare_create(
        self,
        binding: BRegCreateBinding,
        data: dict[str, JsonValue],
        idempotency_key: str,
        *,
        format: RecordFormat = "json",
    ) -> BRegPreparedCreate: ...
    def recover_create(
        self,
        binding: BRegCreateBinding,
        prepared: BRegPreparedCreate,
    ) -> BRegRecoveredCreate: ...
    def execute_recovered_create(
        self,
        binding: BRegCreateBinding,
        recovered: BRegRecoveredCreate,
    ) -> dict[str, Any]: ...
    def patch_record(
        self,
        binding: BRegPatchBinding,
        record_id: str,
        etag: str,
        operations: list[dict[str, JsonValue]] | tuple[dict[str, JsonValue], ...],
        idempotency_key: str,
        *,
        format: RecordFormat = "json",
    ) -> dict[str, Any]: ...
    def action_target_conditions(
        self,
        binding: BRegActionBinding,
        inputs: dict[str, JsonValue],
    ) -> BRegActionTargetConditions: ...
    def action_availability(
        self,
        binding: BRegActionBinding,
        target_input: str,
        inputs: dict[str, JsonValue],
    ) -> BRegActionAvailabilityOutcome: ...
    def invoke_action(
        self,
        binding: BRegActionBinding,
        inputs: dict[str, JsonValue],
        idempotency_key: str,
        conditions: BRegActionTargetConditions | None = None,
    ) -> dict[str, Any]: ...
    def prepare_action(
        self,
        binding: BRegActionBinding,
        inputs: dict[str, JsonValue],
        idempotency_key: str,
        conditions: BRegActionTargetConditions | None = None,
    ) -> BRegPreparedAction: ...
    def recover_action(
        self,
        binding: BRegActionBinding,
        prepared: BRegPreparedAction,
        inputs: dict[str, JsonValue],
        idempotency_key: str,
    ) -> BRegRecoveredAction: ...
    def execute_recovered_action(
        self,
        binding: BRegActionBinding,
        recovered: BRegRecoveredAction,
    ) -> dict[str, Any]: ...
    def execute_recovered_proposal_start(self, binding: BRegActionBinding, recovered: BRegRecoveredAction) -> BRegProposal: ...
    def download_proposal_attachment(self, proposal: BRegProposal, slot: str) -> dict[str, Any]: ...
    def answer_proposal_ask(self, proposal: BRegProposal, ask_id: str, body: BRegProposalAnswerRequest, key: str) -> BRegProposal: ...
    def download_proposal_addition(self, proposal: BRegProposal, addition: str) -> dict[str, Any]: ...
    def send_proposal_message(self, proposal: BRegProposal, text: str, key: str) -> BRegProposal: ...
    def list_proposal_messages(self, proposal: BRegProposal, cursor: str | None = None, limit: int = 20) -> BRegMessagePageOutcome: ...
    def mark_proposal_messages_read(self, proposal: BRegProposal, through: str) -> BRegProposal | None: ...
    def send_proposal_message_from_review(self, binding: BRegProposalReviewBinding, context: BRegProposalReviewDocument, text: str, key: str) -> BRegReviewMessageOutcome: ...
    def list_proposal_messages_from_review(self, binding: BRegProposalReviewBinding, context: BRegProposalReviewDocument, cursor: str | None = None, limit: int = 20) -> BRegMessagePageOutcome: ...
    def mark_proposal_messages_read_from_review(self, binding: BRegProposalReviewBinding, context: BRegProposalReviewDocument, through: str) -> BRegReviewMarkReadOutcome: ...
    def add_proposal_form_entry(self, proposal: BRegProposal, form_id: str, input: dict[str, JsonValue], key: str) -> BRegProposal: ...
    def add_proposal_addition(self, proposal: BRegProposal, slot: str, content_type: str, bytes: bytes, key: str) -> BRegProposal: ...
    def read_proposal_review_status(self, proposal: BRegProposal) -> dict[str, Any]: ...
    def read_proposal_review_status_with_progress(self, proposal: BRegProposal) -> BRegProposalReviewCompleteOutcome: ...
    def read_proposal_review_context(self, proposal: BRegProposal) -> dict[str, Any]: ...
    def read_proposal_review_context_batch(self, binding: BRegProposalReviewBinding, ids: list[str]) -> dict[str, Any]: ...
    def read_proposal_review_by_id(self, binding: BRegProposalReviewBinding, identifier: str) -> dict[str, Any]: ...
    def download_proposal_review_document(self, binding: BRegProposalReviewBinding, context: dict[str, Any], field: str) -> dict[str, Any]: ...
    def upload_proposal_attachment(self, proposal: BRegProposal, slot: str, content_type: str, bytes: bytes, key: str, *, document_type: str | None = None) -> BRegProposal: ...
    def delete_proposal_attachment(self, proposal: BRegProposal, slot: str, key: str) -> BRegProposal: ...
    def tombstone_record(
        self,
        binding: BRegTombstoneBinding,
        record_id: str,
        etag: str,
        idempotency_key: str,
        *,
        format: RecordFormat = "json",
    ) -> dict[str, Any]: ...
    def batch_records(
        self,
        binding: BRegBatchBinding,
        items: Sequence[dict[str, JsonValue]],
        idempotency_key: str,
        *,
        change_context: dict[str, JsonValue] | None = None,
        access_reason: str | None = None,
    ) -> BRegBatchCompleteOutcome: ...
    def create_ingestion_run(
        self,
        record_route: str,
        request: dict[str, JsonValue],
        *,
        access_reason: str | None = None,
    ) -> dict[str, Any]: ...
    def list_ingestion_runs(
        self,
        record_route: str,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        status: IngestionRunStatus | None = None,
        input_digest: str | None = None,
        access_profile: str | None = None,
        access_reason: str | None = None,
    ) -> dict[str, Any]: ...
    def read_ingestion_run(
        self,
        record_route: str,
        run_id: str,
        access_profile: str | None = None,
        *,
        access_reason: str | None = None,
    ) -> dict[str, Any]: ...
    def submit_ingestion_chunk(
        self,
        record_route: str,
        run_id: str,
        chunk: BRegIngestionChunk,
        profile_id: str,
        *,
        access_reason: str | None = None,
    ) -> BRegIngestionChunkSubmissionOutcome: ...
    def cancel_ingestion_run(
        self,
        record_route: str,
        run_id: str,
        access_profile: str | None = None,
        *,
        access_reason: str | None = None,
    ) -> dict[str, Any]: ...
    def ingestion_chunk_receipt(
        self,
        record_route: str,
        run_id: str,
        chunk_index: int,
        profile_id: str,
        *,
        access_reason: str | None = None,
    ) -> BRegIngestionChunkReceiptOutcome: ...

__version__: str

class PrivateKeyJwt:
    """Shared OAuth provider. Returned credentials must be kept out of logs."""
    def __init__(self, config: dict[str, Any]) -> None: ...
    def exchange(self, subject_token: str) -> str:
        """Fresh RFC 8693 exchange, requiring configured resource and scopes."""
        ...
    def bearer_token(self) -> str: ...

BRegProposalTransition = Literal['edit', 'submit', 'revise', 'rebase', 'retry', 'cancel', 'apply']
BRegProposalStatus = Literal['draft', 'awaiting-party', 'in-review', 'approved', 'processing', 'applied', 'rejected', 'cancelled']
class BRegProposal:
    @property
    def response_etag(self) -> str | None:
        """Observed individual response ETag; None means unavailable or unobserved."""
        ...
    @property
    def targets(self) -> list[dict[str, JsonValue]] | None: ...
    @property
    def input(self) -> dict[str, JsonValue] | None: ...
    @property
    def identifier(self) -> str: ...
    @property
    def action_identifier(self) -> str: ...
    @property
    def document(self) -> dict[str, JsonValue]: ...
class BRegProposalCollection: ...
class BRegProposalGetBinding: ...
class BRegProposalReviewBinding: ...
class BRegProposalPage:
    @property
    def not_found(self) -> list[str] | None: ...
    @property
    def items(self) -> list[BRegProposal]: ...
    @property
    def next_cursor(self) -> str | None: ...
class BRegPreparedProposal:
    @staticmethod
    def from_bytes(value: bytes) -> BRegPreparedProposal: ...
    def to_bytes(self) -> bytes: ...

BRegProposalAskState = Literal['open', 'answered', 'expired', 'closed']
class _BRegProposalBasicAskWant(TypedDict):
    kind: Literal['answer', 'document']
class _BRegProposalFormAskWant(TypedDict):
    kind: Literal['form']
    form: str
BRegProposalAskWant = _BRegProposalBasicAskWant | _BRegProposalFormAskWant
class BRegProposalAnswerRequest(TypedDict):
    text: NotRequired[str]
    additions: NotRequired[list[str]]
    formEntries: NotRequired[list[str]]
class BRegProposalAskAnswer(TypedDict):
    text: NotRequired[str]
    additions: list[str]
    formEntries: NotRequired[list[str]]
    answeredAt: str
class BRegProposalAsk(TypedDict):
    id: str
    text: str
    wants: list[BRegProposalAskWant]
    askedAt: str
    dueAt: NotRequired[str]
    state: BRegProposalAskState
    answer: NotRequired[BRegProposalAskAnswer]
    links: dict[str, JsonValue]
class BRegProposalReviewAnswerDownload(TypedDict):
    method: Literal['GET']
    operation: Literal['get-review-context']
    accessProfile: str
    path: str
class BRegProposalReviewAnswerDocument(TypedDict):
    id: str
    sha256: str
    contentType: str
    byteSize: int
    verificationStatus: Literal['notRequired', 'pending', 'approved', 'rejected']
    download: NotRequired[BRegProposalReviewAnswerDownload]
class BRegReviewFormEntry(TypedDict):
    id: str
    addedAt: str
    input: NotRequired[dict[str, JsonValue]]
    contractChanged: NotRequired[bool]
class BRegProposalReviewAnswer(TypedDict):
    text: NotRequired[str]
    documents: list[BRegProposalReviewAnswerDocument]
    formEntries: NotRequired[list[BRegReviewFormEntry]]
    answeredAt: str
class BRegProposalReviewAsk(TypedDict):
    id: str
    text: str
    wants: list[BRegProposalAskWant]
    askedAt: str
    dueAt: NotRequired[str]
    state: BRegProposalAskState
    answer: NotRequired[BRegProposalReviewAnswer]

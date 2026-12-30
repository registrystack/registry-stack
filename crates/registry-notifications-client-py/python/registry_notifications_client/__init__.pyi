from typing import Generic, Literal, TypeAlias, TypedDict, TypeVar

JsonScalar: TypeAlias = str | int | float | bool | None
JsonValue: TypeAlias = JsonScalar | list["JsonValue"] | dict[str, "JsonValue"]
JsonObject: TypeAlias = dict[str, JsonValue]
# Message identifiers are lowercase hyphenated UUIDs, checked by the native
# binding before any request is sent.
MessageId: TypeAlias = str
# RFC 3339 instants, parsed by the runtime.
Instant: TypeAlias = str

Channel: TypeAlias = Literal["email", "sms"]
MessageStatus: TypeAlias = Literal[
    "queued", "sending", "submitted", "delivered", "failed", "expired", "cancelled", "unknown",
]
MessageDispatch: TypeAlias = Literal[
    "queued", "sending", "submitted", "failed", "unknown", "cancelled", "expired",
]
MessageReport: TypeAlias = Literal["none", "sent", "delivered", "undelivered", "unavailable"]
AttemptOutcome: TypeAlias = Literal[
    "in-progress", "accepted", "transient", "permanent", "maybe-sent", "interrupted",
]

class EmailRecipient(TypedDict):
    email: str

class PhoneRecipient(TypedDict):
    phone: str

Recipient: TypeAlias = EmailRecipient | PhoneRecipient

class TemplateReference(TypedDict):
    id: str
    version: str

class _DirectContentOptional(TypedDict, total=False):
    subject: str

class DirectContent(_DirectContentOptional):
    text: str

class _SubmitMessageRequestOptional(TypedDict, total=False):
    template: TemplateReference
    locale: str
    data: JsonValue
    content: DirectContent
    notBefore: Instant
    expiresAt: Instant
    correlationId: str
    fixedRecipient: bool

class SubmitMessageRequest(_SubmitMessageRequestOptional):
    """Exactly one of `template` or `content`; `locale` and `data` accompany a template."""

    senderProfile: str
    to: Recipient

MessageLinks = TypedDict("MessageLinks", {"self": str, "cancel": str})

class MessageReceipt(TypedDict):
    id: MessageId
    status: MessageStatus
    links: MessageLinks

class _AttemptSummaryOptional(TypedDict, total=False):
    finishedAt: Instant

class AttemptSummary(_AttemptSummaryOptional):
    generation: int
    attempt: int
    outcome: AttemptOutcome
    startedAt: Instant
    providerReference: bool

class _MessageViewOptional(TypedDict, total=False):
    reportedAt: Instant
    template: TemplateReference
    correlationId: str
    notBefore: Instant

class MessageView(_MessageViewOptional):
    id: MessageId
    status: MessageStatus
    dispatch: MessageDispatch
    report: MessageReport
    channel: Channel
    senderProfile: str
    to: Recipient
    acceptedAt: Instant
    expiresAt: Instant
    updatedAt: Instant
    attempts: list[AttemptSummary]
    links: MessageLinks

class TemplatePreviewRequest(TypedDict):
    locale: str
    data: JsonValue

SmsEncoding: TypeAlias = Literal["gsm7", "ucs2"]

class SegmentCount(TypedDict):
    """Septets for GSM-7, UTF-16 code units for UCS-2."""

    encoding: SmsEncoding
    units: int
    segments: int

class _RenderedPartsOptional(TypedDict, total=False):
    subject: str
    html: str

class RenderedParts(_RenderedPartsOptional):
    text: str

class _TemplatePreviewOptional(TypedDict, total=False):
    sms: SegmentCount

class TemplatePreview(_TemplatePreviewOptional):
    template: TemplateReference
    locale: str
    channel: Channel
    packageDigest: str
    parts: RenderedParts

T = TypeVar("T")

class Complete(TypedDict, Generic[T]):
    kind: Literal["complete"]
    value: T
    trace_id: str

NotificationsErrorKind: TypeAlias = Literal[
    "configuration", "invalid-request", "transport", "problem", "protocol",
]
# The Rust client answers a code outside this catalogue as a protocol
# failure, so the catalogue is closed.
NotificationsProblemCode: TypeAlias = Literal[
    "acting-for.unsupported",
    "authentication.refused",
    "call-context.invalid",
    "callback.unreadable",
    "callback.unverified",
    "content.invalid",
    "content.too-large",
    "content.too-many-segments",
    "idempotency.expired",
    "idempotency.key-invalid",
    "idempotency.key-reused",
    "message.dispatch-started",
    "message.not-visible",
    "message.terminal",
    "operation.not-authorized",
    "profile.not-authorized",
    "quota.exceeded",
    "rate-limit.exceeded",
    "receipt.unresolved",
    "recipient-quota.exceeded",
    "request.body-too-large",
    "request.invalid",
    "request.method-not-allowed",
    "request.not-found",
    "request.unprocessable",
    "request.unsupported-media-type",
    "service.unavailable",
    "template.data-invalid",
    "template.locale-unavailable",
    "template.not-found",
    "template.render-refused",
]
NotificationsProtocolFailure: TypeAlias = Literal[
    "header-bounds", "trace-context", "media-type", "body", "problem", "status", "protocol",
]

class NotificationsClientError(Exception):
    kind: NotificationsErrorKind
    code: NotificationsProblemCode | None
    title: str | None
    detail: str | None
    status: int | None
    trace_id: str | None
    # Whole seconds a 429 limit refusal asked the caller to wait, from
    # Retry-After, at most one day; None on every other failure. The client
    # never waits on a 429 or retries it; the wait is the caller's to honor.
    retry_after_seconds: int | None
    transport_kind: str | None
    protocol_failure: NotificationsProtocolFailure | None
    # Whether the request may have taken effect although this error was
    # raised: a timeout or broken exchange after sending, an unusable answer,
    # or a 5xx. When True, recover a keyed request by sending it again under
    # the same idempotency key; a new key could apply it twice. False for a
    # configuration or request defect, a connection never established, and
    # every 4xx refusal. It is False for 410 idempotency.expired too, but
    # there an earlier submission under the key was accepted and its message
    # may have been sent: reconcile that submission before choosing a new key.
    outcome_unknown: bool

class NotificationsClient:
    def __init__(self, base_url: str, attempt_timeout_seconds: float | None = None, connect_timeout_seconds: float | None = None, maximum_response_bytes: int | None = None, user_agent: str | None = None, trusted_root_certificates: bytes | None = None, maximum_mutation_retries: int | None = None, refuse_development_peer: bool = False) -> None: ...
    def health(self) -> Complete[None]: ...
    def ready(self) -> Complete[None]: ...
    def submit(self, token: str, idempotency_key: str, request: SubmitMessageRequest) -> Complete[MessageReceipt]: ...
    # Observe the original success using the same body/key and current token; never resend or mutate.
    def message_receipt(self, token: str, idempotency_key: str, request: SubmitMessageRequest) -> Complete[MessageReceipt]: ...
    def message(self, token: str, message_id: MessageId) -> Complete[MessageView]: ...
    def cancel(self, token: str, message_id: MessageId) -> Complete[MessageView]: ...
    def preview(self, token: str, template_id: str, version: str, request: TemplatePreviewRequest) -> Complete[TemplatePreview]: ...

PROBLEM_CODES: list[str]
__version__: str

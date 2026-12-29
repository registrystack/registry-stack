/** An integer for which `Number.isSafeInteger` is true. */
export type SafeInteger = number
/** A string validated as an RFC 9562 UUID by the native binding. */
export type Uuid = string
export type JsonScalar = string | number | boolean | null
export type JsonValue = JsonScalar | ReadonlyArray<JsonValue> | { readonly [key: string]: JsonValue }
export type JsonObject = { readonly [key: string]: JsonValue }

export interface CaseworkClientConfig {
  baseUrl: string
  refuseDevelopmentPeer?: boolean
  attemptTimeoutMilliseconds?: SafeInteger
  connectTimeoutMilliseconds?: SafeInteger
  maximumResponseBytes?: SafeInteger
  userAgent?: string
  trustedRootCertificates?: string
  /**
   * How many times an idempotency-keyed mutation whose outcome is unknown is
   * resent, identically and under the same key, before its error is
   * returned: a whole number from 0 to 2, default 2; 0 sends it once. Reads,
   * unkeyed operations, completion redelivery, and review request creation and
   * cancellation are never resent. Any other value is a `configuration` error.
   */
  maximumMutationRetries?: SafeInteger
}

export type PageStatus = 'complete' | 'budget-exhausted' | 'source-unavailable'
export interface IssuerPrincipal { issuer: string; subject: string }
export type TaskGrantBounds = { type: 'evidence'; requirement: string } | { type: 'breg'; permissions: ReadonlyArray<TaskPermission> } | { type: 'booking'; permissions: ReadonlyArray<BookingTaskPermission> }
export interface TaskPermission { collection: string; operations: ReadonlyArray<string> }
export interface BookingTaskPermission { service: string; location: string; actions: ReadonlyArray<string> }
export interface EvidenceRequesterContext { requesterTags: ReadonlyArray<string>; audience: string }
export interface TaskApprovalRequest { templateId: string; templateVersion: string }
/** Deferred authority keeps its approved deadline; execution credentials stay short-lived. */
export type TaskAuthorizationMode = 'immediate' | 'deferred'
export interface TaskTemplatePreview {
  id: string; version: string; label: string; agent: IssuerPrincipal; client: string; resource: string; scopes: ReadonlyArray<string>; purpose: string
  evidenceContext?: EvidenceRequesterContext; bounds: TaskGrantBounds; subjects: { readonly [key: string]: Exclude<JsonScalar, null> }; lifetimeSeconds: SafeInteger
  /** Omitted for the existing immediate mode. */
  authorizationMode?: TaskAuthorizationMode
}
export interface TaskTemplatePreviews { taskRevision: SafeInteger; templates: ReadonlyArray<TaskTemplatePreview> }
/** Grant metadata deliberately excludes stored subject values. */
export interface TaskGrantView {
  id: string; templateId: string; templateVersion: string; agent: IssuerPrincipal; client: string; resource: string; scopes: ReadonlyArray<string>; purpose: string
  evidenceContext?: EvidenceRequesterContext; bounds: TaskGrantBounds | { type: 'scheduling'; permissions: ReadonlyArray<BookingTaskPermission> }; expiresAt: SafeInteger; invalidated: boolean
  /** Omitted for the existing immediate mode. */
  authorizationMode?: TaskAuthorizationMode
}
export interface TaskGrantList { grants: ReadonlyArray<TaskGrantView> }
export interface TaskGrantRevocation { id: string; invalidated: boolean }
/** A short-lived credential. Do not persist or log the assertion. */
export interface TaskAssertionResponse { assertion: string; expiresAt: SafeInteger; grantExpiresAt: SafeInteger }
export interface TaskGrantStatusDetails {
  grantId: string; sourceIssuer: string; principal: string; client: string; resource: string; purpose: string
  bounds: TaskGrantBounds; subjects: { readonly [key: string]: Exclude<JsonScalar, null> }; expiresAt: SafeInteger
}
export interface TaskGrantStatus { active: boolean; grant?: TaskGrantStatusDetails }

export interface DirectoryMember { issuer: string; subject: string; displayName?: string | null }
export interface Page<T> { items: ReadonlyArray<T>; nextCursor?: string; status: PageStatus }
export type DirectoryTargetPurpose = 'assignment' | 'absence-person' | 'absence-cover'
export type DirectoryTargetsQuery = {
  cursor?: string
  limit?: SafeInteger
} & (
  | { purpose: 'assignment'; queue: string; personIssuer?: never; personSubject?: never }
  | { purpose: 'absence-person'; queue?: never; personIssuer?: never; personSubject?: never }
  | { purpose: 'absence-cover'; queue?: never; personIssuer: string; personSubject: string }
)
export type DirectoryTargetPage = Page<DirectoryMember>
/** The Registry-Source-Profile header selects the source profile; the body is empty. */
export interface QueueRecord { id: string; label: string }
export type RoutingPredicate = { equals: JsonValue } | { oneOf: ReadonlyArray<JsonValue> }
export interface RoutingCondition { stage?: string; fields?: Readonly<Record<string, RoutingPredicate>> }
export interface RoutingRule { id: string; label?: string; because: string; when: RoutingCondition; queue: string }
export type WorkingWeekday = 'monday' | 'tuesday' | 'wednesday' | 'thursday' | 'friday' | 'saturday' | 'sunday'
export interface CalendarPolicy { id: string; timezone: string; workingWeekdays: ReadonlyArray<WorkingWeekday>; holidaySet: string }
export interface WorkingDays { workingDays: SafeInteger }
export interface ClockReminder { id: string; before: WorkingDays }
export type ElapsedDuration = { minutes: SafeInteger } | { hours: SafeInteger } | { days: SafeInteger }
export interface ClockStep { id: string; because: string; at: 'due'; action: { reassign: { queue: string } } }
export type ClockPolicy = {
  type: 'subject'; id: string; anchor: { type: 'request-accepted' }; after: ElapsedDuration
} | {
  type: 'stage'; id: string; anchor: { type: 'stage-entered' }; calendar: string; after: WorkingDays; dueTime: string;
  atRisk?: { before: WorkingDays }; reminders?: ReadonlyArray<ClockReminder>; steps?: ReadonlyArray<ClockStep>
}
export interface Description {
  projectId: string
  policyVersion: string
  queues: ReadonlyArray<QueueRecord>
  reviewPolicies: ReadonlyArray<ReviewPolicy>
  contextProviders: ReadonlyArray<ReviewContextProviderPolicy>
  calendars: ReadonlyArray<CalendarPolicy>
  clocks: ReadonlyArray<ClockPolicy>
}
export interface TeamRecord {
  id: string
  members: ReadonlyArray<DirectoryMember>
  supervisors: ReadonlyArray<DirectoryMember>
  servedQueues: ReadonlyArray<string>
  revision: SafeInteger
}
export interface DirectoryTeamUpdateRequest { staff: ReadonlyArray<DirectoryMember>; supervisors: ReadonlyArray<DirectoryMember>; servedQueues: ReadonlyArray<string> }
export interface DirectoryResponse { revision: SafeInteger; teams: ReadonlyArray<TeamRecord> }
export interface AbsenceInput { person: IssuerPrincipal; from: string; until: string; cover: IssuerPrincipal }
export interface AbsenceRecord extends AbsenceInput { absenceId: string; revision: SafeInteger }
export interface AbsencesQuery { cursor?: string; limit?: SafeInteger }
export interface AbsenceList { directoryRevision: SafeInteger; items: ReadonlyArray<AbsenceRecord>; nextCursor?: string }
export type StaffingDiagnostic = 'no-cover-available' | 'insufficient-distinct-approvers'
export interface AssignmentRequest { assignee: IssuerPrincipal; reason?: string }
export interface DelegateRequest { delegate: IssuerPrincipal; reason?: string }
export interface ReviewCaseloadMoveRequest { from: IssuerPrincipal; to: IssuerPrincipal; queue?: string; reason: string }
export interface ReviewCaseloadTask { taskId: Uuid; revision: SafeInteger }
export interface ReviewCaseloadPreview { previewId: Uuid; directoryRevision: SafeInteger; tasks: ReadonlyArray<ReviewCaseloadTask>; expiresAt: string }
export interface ReviewCaseloadApplyRequest { previewId: Uuid }
export interface ReviewCaseloadResult { moved: ReadonlyArray<ReviewCaseloadTask> }
export interface BootstrapDirectoryRequest {
  teamId: string
  staff: ReadonlyArray<IssuerPrincipal>
  supervisors: ReadonlyArray<IssuerPrincipal>
  queueId: string
}
export interface CaseworkOutcome<T> { kind: 'complete'; value: T; traceId: string }

export type KnownCaseworkProblemCode =
  | 'absence.cover-cycle'
  | 'absence.invalid-period'
  | 'absence.overlap'
  | 'absence.self-cover'
  | 'access-profile.ambiguous'
  | 'acting-for.unsupported'
  | 'authentication.refused'
  | 'call-context.invalid'
  | 'clock.recompute-preview-expired' | 'cursor.expired'
  | 'cursor.invalid'
  | 'idempotency.expired'
  | 'idempotency.key-invalid'
  | 'idempotency.key-reused'
  | 'operation.not-authorized'
  | 'precondition.failed'
  | 'precondition.required'
  | 'profile.not-authorized'
  | 'profile.not-human'
  | 'request.body-too-large'
  | 'request.invalid'
  | 'request.limit-out-of-range'
  | 'request.method-not-allowed'
  | 'request.not-found'
  | 'request.unprocessable'
  | 'request.unsupported-media-type'
  | 'review.distinct-approver-required'
  | 'review.ask-already-open'
  | 'review.ask-answer-required'
  | 'review.ask-answer-time-invalid'
  | 'review.ask-form-unknown'
  | 'review.ask-limit-reached'
  | 'review.ask-not-offered'
  | 'review.ask-not-open'
  | 'review.ask-producer-unsupported'
  | 'review.ask-task-inactive'
  | 'review.blocked'
  | 'review.file-not-accepted'
  | 'review.file-not-attached'
  | 'review.file-not-ready'
  | 'review.file-store-not-configured'
  | 'review.file-store-unavailable'
  | 'review.initiator-excluded'
  | 'review.initiator-required'
  | 'review.query-too-broad'
  | 'review.policy-mismatch'
  | 'review.result-expired'
  | 'review.submission-conflict'
  | 'review.task-not-held'
  | 'runtime.failure'
  | 'service.unavailable'
  | 'source-authorization.required'
  | 'source-profile.not-applicable'
  | 'source-profile.required'
  | 'source.bad-gateway'
  | 'source.unavailable'
  | 'source.version-mismatch'
  | 'source.version-unavailable'
export type CaseworkProblemCode = KnownCaseworkProblemCode | (string & {})
export type CaseworkProtocolFailure = 'header-bounds' | 'trace-context' | 'media-type' | 'body' | 'problem' | 'status' | 'protocol'

export interface HumanSourceCredential {
  sourceProfile: string
  token: string
}

export interface ReviewTaskGrantReadOptions {
  sourceCredential?: HumanSourceCredential | null
  taskId: Uuid
  sourceProfile?: string | null
}

export class CaseworkClientError extends Error {
  readonly kind: 'configuration' | 'invalid-request' | 'transport' | 'problem' | 'protocol'
  /**
   * Whether the request may have taken effect although this error was
   * raised: a timeout or broken exchange after sending, an unusable answer,
   * or a 5xx. When true, recover a keyed request by sending it again under
   * the same idempotency key; a new key could apply it twice. False for a
   * configuration or request defect, a connection never established, and
   * every 4xx refusal. It is false for `410 idempotency.expired` too, but
   * there an earlier attempt under the key committed and only its stored
   * response was erased by retention: reconcile the original operation, by
   * reading the item, review request, or directory, before choosing a new
   * key.
   */
  readonly outcomeUnknown: boolean
  readonly code?: CaseworkProblemCode
  readonly problemType?: string
  readonly detail?: string
  readonly status?: SafeInteger
  readonly traceId?: string
  readonly validation?: {
    readonly path: string
    readonly reason: 'binding-invalid' | 'field-required' | 'policy-not-allowed' | 'reference-invalid' | 'object-required' | 'maximum-bytes-exceeded' | 'maximum-depth-exceeded' | 'schema-mismatch' | 'outcome-not-declared' | 'reason-required' | 'text-invalid' | 'result-not-declared' | 'result-required' | 'field-not-declared' | 'constraint-invalid' | 'constraint-violated' | 'public-reason-required' | 'public-reason-not-declared' | 'approval-outcome-differs'
    /** Outcome identifiers the review policy declares for the requested settlement when an outcome is refused; empty otherwise. */
    readonly allowed: ReadonlyArray<string>
  }
  readonly transportKind?: string
  readonly protocolFailure?: CaseworkProtocolFailure
}

export type ClockRuntimeState = 'running' | 'completed' | 'cancelled' | 'verification-pending' | 'source-facts-missing'
export type ClockNextEffect =
  | { kind: 'reminder'; id: string; at: string }
  | { kind: 'reassign'; id: string; at: string; because: string; queueId: string }
export interface HolidaySetDocument { holidaySet: string; revision: SafeInteger; dates: ReadonlyArray<string> }
export interface HolidaySetRevisionInput { document: HolidaySetDocument }
export interface ReviewClockRecomputeRequest { taskIds: ReadonlyArray<Uuid> }
export interface ReviewClockRecomputeTask { taskId: Uuid; revision: SafeInteger; deadlineAt?: string }
export interface ReviewClockRecomputePreview { previewId: Uuid; directoryRevision: SafeInteger; tasks: ReadonlyArray<ReviewClockRecomputeTask>; expiresAt: string }
export interface ReviewClockRecomputeApplyRequest { previewId: Uuid }
export interface ReviewClockRecomputeResult { tasks: ReadonlyArray<ReviewClockRecomputeTask> }

export type ContentDigest = `sha256:${string}`
export interface SubjectBinding { source: string; type: string; id: string; version: string; digest: ContentDigest }
export interface PolicyBinding { id: string; version: string; digest: ContentDigest }
/** Select the current admitted policy by ID, or require one complete exact pin. */
export type PolicySelection = { id: string; version?: never; digest?: never } | PolicyBinding
export interface HumanIdentity { issuer: string; principalClaim: string; subject: string }
export type ReviewContext =
  | { mode: 'submitted'; snapshot: Readonly<Record<string, JsonValue>> }
  | { mode: 'current-source'; binding: { reference: string } }
/** The step of a procedure a request is for, and the round it is asked in. Leaving `round` out means 1. */
export interface ReviewWork { procedure: string; step: string; round?: number }
export interface ReviewCreateRequest {
  policy: PolicySelection
  subject: SubjectBinding
  requesterReference: string
  title?: string
  /** When the producer's work was first submitted for review, as an RFC 3339 time. A corrected version keeps it, so Casework can order its queue by it. Casework bounds it by its own receipt time and starts no deadline from it. */
  firstSubmittedAt?: string
  initiator?: HumanIdentity
  /** On a resubmission, the names (never the values) of the inputs that changed. */
  changedInputs?: ReadonlyArray<string>
  /** The submission digest accepted for the earlier version `changedInputs` compares with. Send it only beside that list. */
  comparedSubmissionDigest?: ContentDigest
  /** Keeps requests of procedures that share a policy apart. Send identifiers, never personal data. */
  work?: ReviewWork
  context: ReviewContext
  resultConstraints?: JsonObject | null
}
export interface ReviewRequestAccepted {
  requestId: Uuid
  subject: SubjectBinding
  policy: PolicyBinding
  submissionDigest: ContentDigest
}
export type ReviewRequestLifecycle = 'reviewing' | 'approved' | 'rejected' | 'changes-requested' | 'answered' | 'cancelled' | 'superseded'
export interface ReviewRequestView extends ReviewRequestAccepted {
  requesterReference: string
  lifecycle: ReviewRequestLifecycle
  activeStage?: string
  createdAt: string
  updatedAt: string
}
export type ReviewResultStatus = 'approved' | 'rejected' | 'changes-requested' | 'answered' | 'cancelled' | 'superseded'
export interface ReviewResult extends ReviewRequestAccepted {
  resultId: Uuid
  status: ReviewResultStatus
  outcome?: string
  publicReason?: string
  result?: JsonObject
  completedAt: string
  availableUntil: string
}
export type ReviewResultOutcome =
  | { kind: 'available'; value: ReviewResult; traceId: string }
  | { kind: 'pending' | 'concealed_or_unknown' | 'expired'; value: null; traceId: string }
export interface ReviewResultFeedEntry { eventId: Uuid; requestId: Uuid; resultId: Uuid; completedAt: string }
export interface ReviewResultFeedPage { items: ReadonlyArray<ReviewResultFeedEntry>; nextCursor?: Uuid }
export interface ReviewCancelRequest { subject: SubjectBinding; reason: string }
export type ReviewCancelResponse =
  | { outcome: 'cancelled'; result: ReviewResult }
  | { outcome: 'already-terminal'; result: ReviewResult }
export interface ReviewPageQuery { cursor?: Uuid; limit?: SafeInteger }
export type ReviewTaskOwnership = 'assigned-to-me' | 'unclaimed'
export type ReviewTaskSort = 'due' | 'subject' | 'reference'
export type ReviewTaskMarker = 'waiting' | 'answered' | 'expired'
export interface ReviewStaffingPageQuery { queue?: string; ownership?: ReviewTaskOwnership; marker?: ReviewTaskMarker; reference?: string; sort?: ReviewTaskSort; cursor?: Uuid; limit?: SafeInteger }
/** A subject selector is absent or names every component of its immutable binding. */
export type ReviewStaffingQuery = ReviewStaffingPageQuery & (
  | { subjectSource?: never; subjectType?: never; subjectId?: never; subjectVersion?: never; subjectDigest?: never }
  | { subjectSource: string; subjectType: string; subjectId: string; subjectVersion: string; subjectDigest: ContentDigest }
)
export type OperatorReviewState = 'reviewing' | 'closed'
export interface OperatorReviewRequestQuery extends ReviewPageQuery {
  state?: OperatorReviewState
  minAgeSeconds?: SafeInteger
}
export interface OperatorReviewRequest { requestId: Uuid; state: OperatorReviewState; createdAt: string }
export interface OperatorReviewRequestPage { items: ReadonlyArray<OperatorReviewRequest>; nextCursor?: Uuid }
export type CompletionDeliveryState = 'pending' | 'retrying' | 'leased' | 'unknown' | 'dead-lettered' | 'expired' | 'delivered' | 'cancelled'
export type CompletionFailureClass = 'delivery_failed' | 'destination_unconfigured' | 'delivery_unreadable'
  | 'attempts_exhausted' | 'policy_refused' | 'recovery_failed' | 'expiry_failed' | 'other'
export interface CompletionDeliveryQuery extends ReviewPageQuery {
  requestId?: Uuid
  state?: CompletionDeliveryState
  minAgeSeconds?: SafeInteger
}
export type CompletionRedeliveryReason = 'receiver-recovered' | 'response-lost' | 'incident'
export interface CompletionRedeliveryRequest { reasonCode: CompletionRedeliveryReason }
export interface CompletionDelivery {
  eventId: Uuid
  requestId: Uuid
  state: CompletionDeliveryState
  attempts: SafeInteger
  redeliveryGeneration?: SafeInteger
  lastFailureClass?: CompletionFailureClass
  completedAt: string
  updatedAt: string
}
export interface CompletionDeliveryPage { items: ReadonlyArray<CompletionDelivery>; nextCursor?: Uuid }
export interface SupervisoryReviewTaskQuery extends ReviewPageQuery { queue?: string; requestId?: Uuid; state?: SupervisoryReviewTaskState }
export interface OwnReviewDecisionQuery extends ReviewPageQuery { queue?: string }
export type ReviewTaskState = 'open' | { held: { holder: IssuerPrincipal } } | 'decided'
export type ReviewDecisionType = 'approve' | 'reject' | 'changes-requested' | 'answer'
export interface ReviewDecisionReceipt {
  policy: PolicyBinding
  decision: ReviewDecisionType
  outcome: string
  outcomeLabel?: string
  decidedAt: string
}
export interface OwnReviewDecision {
  taskId: Uuid
  requestId: Uuid
  queue: string
  requesterReference: string
  title?: string
  decisionReceipt: ReviewDecisionReceipt
}
export interface OwnReviewDecisionPage { items: ReadonlyArray<OwnReviewDecision>; nextCursor?: Uuid; status: PageStatus }
export interface ReviewTask {
  subject: SubjectBinding
  requesterReference: string
  title?: string
  /** When Casework received the review request. */
  receivedAt: string
  /** When the producer says the application was first submitted. Lists of work put the earliest first, or `receivedAt` when it is absent. */
  firstSubmittedAt?: string
  deadlineAt?: string | null
  createdAt: string
  displayReference?: string
  taskId: Uuid
  requestId: Uuid
  stageIndex: SafeInteger
  stageId: string
  queue: string
  revision: SafeInteger
  eligibleProfiles: ReadonlyArray<string>
  state: ReviewTaskState
  heldByCaller: boolean
  staffingDiagnostic?: StaffingDiagnostic
  decidedByCaller?: boolean
  decisionReceipt?: ReviewDecisionReceipt
  marker?: ReviewTaskMarker
  /** Party messages on the source thread that no office reader has read, when positive. */
  unreadMessages?: SafeInteger
}
export interface ReviewTaskPage { items: ReadonlyArray<ReviewTask>; nextCursor?: Uuid; status: PageStatus }
export type SupervisoryReviewTaskState = 'open' | 'held' | 'decided'
export interface SupervisoryReviewTask {
  taskId: Uuid
  requestId: Uuid
  queue: string
  revision: SafeInteger
  state: SupervisoryReviewTaskState
  staffingDiagnostic?: StaffingDiagnostic
  accountabilityEventId?: Uuid
}
export interface SupervisoryReviewTaskPage { items: ReadonlyArray<SupervisoryReviewTask>; nextCursor?: Uuid; status: PageStatus }
export type ReviewSourceBindingStatus = 'current' | 'binding-changed'
export interface ReviewSourceProjection { binding: SubjectBinding; displayReference?: string; display: Readonly<Record<string, JsonValue>> }
export type ReviewTaskContextData =
  | { mode: 'submitted'; snapshot: Readonly<Record<string, JsonValue>> }
  | { mode: 'current-source'; reference: string; bindingStatus: ReviewSourceBindingStatus; projection?: ReviewSourceProjection }
export type ReviewAskWant = { kind: 'answer' } | { kind: 'document' } | { kind: 'form'; form: string }
export type ReviewAskState = 'open' | 'answered' | 'expired' | 'closed'
export interface ReviewTaskAskRequest { text: string; wants: ReadonlyArray<ReviewAskWant> }
export interface ReviewAsk {
  askId: Uuid
  requestId: Uuid
  subject: SubjectBinding
  text: string
  wants: ReadonlyArray<ReviewAskWant>
  askedAt: string
  dueAt?: string
  state: ReviewAskState
  answeredAt?: string
  closedAt?: string
}
export interface ReviewTaskAsked { task: ReviewTask; ask: ReviewAsk }
export interface ReviewAnswerDownload {
  method: 'GET'
  operation: string
  accessProfile: string
  path: string
}
export interface ReviewAnswerDocument {
  id: string
  sha256: string
  contentType: string
  byteSize: number
  verificationStatus?: string
  download?: ReviewAnswerDownload
}
export interface ReviewContextAnswer {
  text?: string
  documents: ReadonlyArray<ReviewAnswerDocument>
  answeredAt: string
  formEntries?: ReadonlyArray<{id: string; addedAt: string; input?: JsonObject; contractChanged?: boolean}>
}
export interface ReviewContextAsk {
  askId: Uuid
  taskId: Uuid
  text: string
  wants: ReadonlyArray<ReviewAskWant>
  askedAt: string
  dueAt?: string
  state: ReviewAskState
  answeredAt?: string
  answer?: ReviewContextAnswer
}
export interface ReviewTaskContext {
  taskId: Uuid
  requestId: Uuid
  subject: SubjectBinding
  requesterReference: string
  title?: string
  policy: PolicyBinding
  /** Absent on a settled review whose stored policy this service can no longer run. */
  policyClosure?: ReviewPolicyClosure
  resultConstraints?: JsonObject
  context: ReviewTaskContextData
  asks?: ReadonlyArray<ReviewContextAsk>
  additionalForms?: Readonly<Record<string, string>>
  messages?: JsonObject
}
export type ReviewClockCorrelation =
  | { scope: 'subject'; source: string; subjectType: string; id: string }
  | { scope: 'activity'; taskId: Uuid; stageId: string }
export interface ReviewClockOccurrence {
  clockOccurrenceId: Uuid
  clockId: string
  requestId: Uuid
  correlation: ReviewClockCorrelation
  state: 'running' | 'paused' | 'completed' | 'cancelled' | 'source-facts-missing'
  policyDigest: ContentDigest
  anchorAt: string
  dueAt?: string
  atRiskAt?: string
  completedAt?: string
}
export interface ReviewTaskDraftInput { body: JsonValue }
export interface ReviewTaskDraft { taskId: Uuid; author: IssuerPrincipal; body: JsonValue; revision: SafeInteger; updatedAt: string }
/** One exact file version, as a result names it. */
export interface ReviewResultFile { documentId: Uuid; versionId: Uuid; digest: ContentDigest; mediaType: string; byteSize: SafeInteger }
/** The file on a held review task. A result names `file` unchanged once `status` is `ready`. */
export interface ReviewTaskFile { file: ReviewResultFile; status: 'awaiting-content' | 'pending' | 'ready' | 'rejected' | 'unavailable' }
export type DecisionKind =
  | { type: 'approve'; outcome: string; publicReason?: string | null }
  | { type: 'reject' | 'changes-requested' | 'answer'; outcome: string; reason?: string | null; publicReason?: string | null; result?: JsonObject | null }
export interface Decision { taskId: Uuid; requestId: Uuid; stageId: string; reviewer: IssuerPrincipal; profileId: string; decision: DecisionKind }
export interface ReviewTaskDecisionRequest { decision: DecisionKind }
export type ReviewHistoryAudience = 'reviewers' | 'requester'
export interface ReviewNoteRequest { audience: ReviewHistoryAudience; note: string }
export interface ReviewHistoryEntry { eventId: Uuid; requestId: Uuid; taskId?: Uuid; kind: string; actorRef?: string; detail: JsonValue; occurredAt: string }
export interface ReviewHistoryPage { items: ReadonlyArray<ReviewHistoryEntry>; nextCursor?: Uuid }
export interface ReviewAccountabilityRecord {
  eventId: Uuid; requestId: Uuid; taskId: Uuid; actorRef: string; actor: IssuerPrincipal
  profileId: string; decision: string; privateReason?: string; resultDigest?: string
  occurredAt: string; retainedUntil: string
  decisionReceipt?: ReviewDecisionReceipt
}
export interface ReviewStageAsksPolicy { answerWithin?: ElapsedDuration; onDue?: 'return-to-reviewer'; pauseClocks?: boolean; requireAnswerBeforeApproval?: boolean }
export interface ReviewStagePolicy { id: string; label?: string; publicProgressCode?: string; queue: string; decidingProfiles: ReadonlyArray<string>; requiredApprovals: SafeInteger; outcomes?: ReadonlyArray<string>; negativeDecisions?: 'settle' | 'advise'; asks?: ReviewStageAsksPolicy; excludeInitiator?: boolean; excludePreviousStageReviewers?: boolean }
export interface ReviewRetentionPolicy { terminalRetentionDays: SafeInteger; accountabilityRetentionDays: SafeInteger }
export interface ReviewContextContract { id: string; revision: ContentDigest; schemaDigest: ContentDigest }
export type ReviewContextPolicy = { mode: 'submitted' } | { mode: 'current-source'; provider: string; contract: ReviewContextContract }
export type ReviewContextCapability = 'human-display' | 'service-status' | 'task-grant-context' | 'routing-context'
export interface ReviewContextProviderPolicy { id: string; capabilities: ReadonlyArray<ReviewContextCapability>; sourceNamespace: string; deploymentRef: string; serviceProfiles?: Partial<Record<ReviewContextCapability, string>> }
export interface AnswerSource {
  policy: string
  procedure: string
  step: string
  question?: Readonly<Record<string, string>>
  result?: Readonly<Record<string, string>>
  untimed?: boolean
}
export type RequiredReviewAnswer = {
  version: string
  digest: ContentDigest
  outcome: string
} & (
  | { from?: AnswerSource & { untimed?: false }; expiresAfterSeconds: ReadonlyArray<SafeInteger> }
  | { from: AnswerSource & { untimed: true }; expiresAfterSeconds?: never }
)
export interface ReviewOutcomePolicy {
  id: string
  label: string
  settlement: 'approved' | 'rejected' | 'changes-requested' | 'answered'
  reasonRequired: boolean
  publicReason: 'required' | 'optional' | 'none'
  /** Unicode scalar values. The protocol byte limit also applies. */
  maximumPublicReasonLength?: SafeInteger
  resultRequired?: boolean
}
export interface ReviewPolicy {
  id: string
  label?: string
  version: string
  purpose: 'approval' | 'answer'
  resubmission?: 'first-stage' | 'resume-at-returning-stage'
  correctable?: ReadonlyArray<string>
  requiredAnswers?: Readonly<Record<string, RequiredReviewAnswer>>
  context: ReviewContextPolicy
  routing?: ReadonlyArray<RoutingRule>
  stages: ReadonlyArray<ReviewStagePolicy>
  clocks?: ReadonlyArray<string>
  retention: ReviewRetentionPolicy
  displaySchema: JsonValue
  resultSchema?: JsonValue
  outcomes?: ReadonlyArray<ReviewOutcomePolicy>
}
export interface ReviewPolicyClosure {
  /** The form the closure is stored in. Absent names the first form. */
  format?: string
  resubmission?: 'first-stage' | 'resume-at-returning-stage'
  correctable?: ReadonlyArray<string>
  requiredAnswers?: Readonly<Record<string, RequiredReviewAnswer>>
  identity: PolicyBinding
  label?: string
  purpose: 'approval' | 'answer'
  context: ReviewContextPolicy
  routing?: ReadonlyArray<RoutingRule>
  dependencies: JsonObject
  stages: ReadonlyArray<ReviewStagePolicy>
  clocks?: ReadonlyArray<string>
  retention: ReviewRetentionPolicy
  displaySchema: JsonValue
  resultSchema?: JsonValue
  outcomes?: ReadonlyArray<ReviewOutcomePolicy>
}

/** Compute the canonical producer submission digest locally, without I/O. */
export function submissionDigest(producer: string, sourceNamespace: string, request: ReviewCreateRequest): ContentDigest

export class CaseworkClient {
  humanSourceCredentialContract(): string
  constructor(config: CaseworkClientConfig)
  description(token: string, profile?: string | null): Promise<CaseworkOutcome<Description>>
  createOrRecoverReviewRequest(token: string, profile: string | null | undefined, idempotencyKey: string, request: ReviewCreateRequest, expectedSubmissionDigest: ContentDigest): Promise<CaseworkOutcome<ReviewRequestAccepted>>
  reviewRequest(token: string, profile: string | null | undefined, requestId: Uuid): Promise<CaseworkOutcome<ReviewRequestView>>
  reviewResult(token: string, profile: string | null | undefined, accepted: ReviewRequestAccepted): Promise<ReviewResultOutcome>
  reviewResults(token: string, profile?: string | null, query?: ReviewPageQuery | null): Promise<CaseworkOutcome<ReviewResultFeedPage>>
  cancelReviewRequest(token: string, profile: string | null | undefined, accepted: ReviewRequestAccepted, idempotencyKey: string, request: ReviewCancelRequest): Promise<CaseworkOutcome<ReviewCancelResponse>>
  operatorReviewRequests(token: string, profile?: string | null, query?: OperatorReviewRequestQuery | null): Promise<CaseworkOutcome<OperatorReviewRequestPage>>
  operatorReviewRequest(token: string, profile: string | null | undefined, requestId: Uuid): Promise<CaseworkOutcome<OperatorReviewRequest>>
  completionDeliveries(token: string, profile?: string | null, query?: CompletionDeliveryQuery | null): Promise<CaseworkOutcome<CompletionDeliveryPage>>
  completionDelivery(token: string, profile: string | null | undefined, eventId: Uuid): Promise<CaseworkOutcome<CompletionDelivery>>
  redeliverCompletion(token: string, profile: string | null | undefined, eventId: Uuid, generation: SafeInteger, idempotencyKey: string, request: CompletionRedeliveryRequest): Promise<CaseworkOutcome<null>>
  reviewPolicies(token: string, profile?: string | null): Promise<CaseworkOutcome<ReadonlyArray<ReviewPolicyClosure>>>
  reviewPolicy(token: string, profile: string | null | undefined, policyId: string): Promise<CaseworkOutcome<ReviewPolicyClosure>>
  nextReviewTask(token: string, profile?: string | null, query?: ReviewStaffingQuery | null, sourceProfile?: string | null, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<ReviewTask | null>>
  reviewTasks(token: string, profile?: string | null, query?: ReviewStaffingQuery | null, sourceProfile?: string | null, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<ReviewTaskPage>>
  supervisoryReviewTasks(token: string, profile?: string | null, query?: SupervisoryReviewTaskQuery | null, sourceProfile?: string | null, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<SupervisoryReviewTaskPage>>
  ownReviewDecisions(token: string, profile?: string | null, query?: OwnReviewDecisionQuery | null, sourceProfile?: string | null, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<OwnReviewDecisionPage>>
  reviewTask(token: string, profile: string | null | undefined, taskId: Uuid, sourceProfile?: string | null, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<ReviewTask>>
  reviewTaskContext(token: string, profile: string | null | undefined, taskId: Uuid, sourceProfile?: string | null, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<ReviewTaskContext>>
  previewReviewTaskTemplates(token: string, profile: string | null | undefined, options: ReviewTaskGrantReadOptions): Promise<CaseworkOutcome<TaskTemplatePreviews>>
  listReviewTaskGrants(token: string, profile: string | null | undefined, options: ReviewTaskGrantReadOptions): Promise<CaseworkOutcome<TaskGrantList>>
  approveReviewTaskGrant(token: string, profile: string | null | undefined, taskId: Uuid, expectedRevision: SafeInteger, idempotencyKey: string, approval: TaskApprovalRequest, sourceProfile?: string | null, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<TaskGrantView>>
  revokeReviewTaskGrant(token: string, profile: string | null | undefined, taskId: Uuid, grantId: string): Promise<CaseworkOutcome<TaskGrantRevocation>>
  claimReviewTask(token: string, profile: string | null | undefined, taskId: Uuid, expectedRevision: SafeInteger, idempotencyKey: string, sourceProfile?: string | null, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<ReviewTask>>
  releaseReviewTask(token: string, profile: string | null | undefined, taskId: Uuid, expectedRevision: SafeInteger, idempotencyKey: string): Promise<CaseworkOutcome<ReviewTask>>
  assignReviewTask(token: string, profile: string | null | undefined, taskId: Uuid, expectedRevision: SafeInteger, idempotencyKey: string, request: AssignmentRequest, sourceProfile?: string, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<ReviewTask>>
  delegateReviewTask(token: string, profile: string | null | undefined, taskId: Uuid, expectedRevision: SafeInteger, idempotencyKey: string, request: DelegateRequest, sourceProfile?: string, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<ReviewTask>>
  reviewTaskDraft(token: string, profile: string | null | undefined, taskId: Uuid, sourceProfile?: string, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<ReviewTaskDraft | null>>
  saveReviewTaskDraft(token: string, profile: string | null | undefined, taskId: Uuid, expectedRevision: SafeInteger, idempotencyKey: string, draft: ReviewTaskDraftInput, sourceProfile?: string, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<ReviewTaskDraft>>
  deleteReviewTaskDraft(token: string, profile: string | null | undefined, taskId: Uuid, expectedRevision: SafeInteger, idempotencyKey: string, sourceProfile?: string, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<null>>
  attachReviewTaskFile(token: string, profile: string | null | undefined, taskId: Uuid, mediaType: string, content: Buffer, sourceProfile?: string | null, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<ReviewTaskFile>>
  reviewTaskFile(token: string, profile: string | null | undefined, taskId: Uuid, sourceProfile?: string | null, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<ReviewTaskFile>>
  removeReviewTaskFile(token: string, profile: string | null | undefined, taskId: Uuid, sourceProfile?: string | null, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<null>>
  openReviewTaskFile(token: string, profile: string | null | undefined, taskId: Uuid, file: ReviewResultFile, sourceProfile?: string | null, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<Buffer>>
  openReviewTaskContextFile(token: string, profile: string | null | undefined, taskId: Uuid, file: ReviewResultFile, sourceProfile?: string | null, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<Buffer>>
  openReviewResultFile(token: string, profile: string | null | undefined, requestId: Uuid, file: ReviewResultFile): Promise<CaseworkOutcome<Buffer>>
  askApplicant(token: string, profile: string | null | undefined, taskId: Uuid, expectedRevision: SafeInteger, idempotencyKey: string, ask: ReviewTaskAskRequest, sourceProfile?: string | null, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<ReviewTaskAsked>>
  decideReviewTask(token: string, profile: string | null | undefined, taskId: Uuid, expectedRevision: SafeInteger, idempotencyKey: string, decision: ReviewTaskDecisionRequest, sourceProfile?: string | null, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<null>>
  reviewHistory(token: string, profile: string | null | undefined, requestId: Uuid, query?: ReviewPageQuery | null, sourceProfile?: string | null, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<ReviewHistoryPage>>
  addReviewNote(token: string, profile: string | null | undefined, requestId: Uuid, idempotencyKey: string, note: ReviewNoteRequest, sourceProfile?: string | null, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<ReviewHistoryEntry>>
  reviewClocks(token: string, profile: string | null | undefined, requestId: Uuid, sourceProfile?: string | null, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<ReadonlyArray<ReviewClockOccurrence>>>
  reviewAccountability(token: string, profile: string | null | undefined, eventId: Uuid): Promise<CaseworkOutcome<ReviewAccountabilityRecord>>
  taskAssertion(token: string, grantId: string): Promise<CaseworkOutcome<TaskAssertionResponse>>
  /** Exact empty-POST authority route for the shared remote exchange provider. */
  taskAssertionEndpoint(grantId: string): string
  taskGrantStatus(token: string, grantId: string): Promise<CaseworkOutcome<TaskGrantStatus>>
  reviewTaskHoldings(token: string, profile?: string | null, query?: ReviewStaffingQuery | null, sourceProfile?: string | null, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<ReviewTaskPage>>
  directory(token: string, profile?: string | null): Promise<CaseworkOutcome<DirectoryResponse>>
  directoryTargets(token: string, profile: string | null | undefined, query: DirectoryTargetsQuery): Promise<CaseworkOutcome<DirectoryTargetPage>>
  bootstrapDirectory(token: string, profile: string | null | undefined, expectedRevision: SafeInteger, idempotencyKey: string, request: BootstrapDirectoryRequest): Promise<CaseworkOutcome<DirectoryResponse>>
  updateDirectoryTeam(token: string, profile: string | null | undefined, teamId: string, expectedRevision: SafeInteger, idempotencyKey: string, request: DirectoryTeamUpdateRequest): Promise<CaseworkOutcome<DirectoryResponse>>
  holidayRevision(token: string, profile: string | null | undefined, holidaySet: string, revision: SafeInteger): Promise<CaseworkOutcome<HolidaySetDocument>>
  createHolidayRevision(token: string, profile: string | null | undefined, idempotencyKey: string, request: HolidaySetRevisionInput): Promise<CaseworkOutcome<HolidaySetDocument>>
  previewClockRecompute(token: string, profile: string | null | undefined, request: ReviewClockRecomputeRequest, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<ReviewClockRecomputePreview>>
  applyClockRecompute(token: string, profile: string | null | undefined, idempotencyKey: string, request: ReviewClockRecomputeApplyRequest, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<ReviewClockRecomputeResult>>
  absences(token: string, profile?: string | null, query?: AbsencesQuery | null): Promise<CaseworkOutcome<AbsenceList>>
  createAbsence(token: string, profile: string | null | undefined, expectedRevision: SafeInteger, idempotencyKey: string, request: AbsenceInput): Promise<CaseworkOutcome<AbsenceRecord>>
  updateAbsence(token: string, profile: string | null | undefined, absenceId: string, expectedRevision: SafeInteger, idempotencyKey: string, request: AbsenceInput): Promise<CaseworkOutcome<AbsenceRecord>>
  deleteAbsence(token: string, profile: string | null | undefined, absenceId: string, expectedRevision: SafeInteger, idempotencyKey: string): Promise<CaseworkOutcome<null>>
  previewCaseloadMove(token: string, profile: string | null | undefined, movement: ReviewCaseloadMoveRequest, sourceProfile?: string | null, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<ReviewCaseloadPreview>>
  applyCaseloadMove(token: string, profile: string | null | undefined, idempotencyKey: string, request: ReviewCaseloadApplyRequest, sourceProfile?: string | null, sourceCredential?: HumanSourceCredential | null): Promise<CaseworkOutcome<ReviewCaseloadResult>>
}


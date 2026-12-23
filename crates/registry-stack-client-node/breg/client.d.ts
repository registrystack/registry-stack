/** Cancellation applies to this read only, including credential acquisition and
 * response body reads. A cancelled read rejects with kind `cancelled`; it never
 * retries or advances a continuation. Mutations do not accept this option. */
export interface ReadRequestOptions { readonly signal?: AbortSignal }

export type JsonScalar = string | number | boolean | null
export type JsonValue = JsonScalar | ReadonlyArray<JsonValue> | { readonly [key: string]: JsonValue }
/** Structured mutation inputs reject integer-valued numbers outside
 * `Number.isSafeInteger`. Use the corresponding `...Json` method for exact
 * wider integer values. */
export type JsonObject = { readonly [key: string]: JsonValue }
/** An integer that satisfies `Number.isSafeInteger` and the option's documented bounds. */
export type SafeInteger = number

export type HookVerificationRefusalCode =
  | 'missing-header'
  | 'duplicate-header'
  | 'invalid-content-type'
  | 'invalid-id'
  | 'invalid-timestamp'
  | 'stale-delivery'
  | 'malformed-signature'
  | 'unsupported-version'
  | 'signature-mismatch'
  | 'body-too-large'
  | 'invalid-key'
  | 'invalid-envelope'
  | 'id-mismatch'

export interface HookDeliveryInput {
  headers: Readonly<Record<string, string>>
  /** Exact bytes in a non-shared backing store. */
  body: Buffer
  /** Secret bytes in a non-shared backing store. */
  key: Buffer
  /** Previous secret bytes during key rotation, in a non-shared backing store. */
  previousKey?: Buffer
  /**
   * Window around the receiver clock, in whole seconds from 1 to 3600. With
   * neither this nor `callerEnforcedFreshness`, the window is 300 seconds.
   * Cannot be combined with `callerEnforcedFreshness`.
   */
  maxSkewSeconds?: number
  /**
   * Check only that the delivery time is well formed. The caller enforces its
   * own window. Cannot be combined with `maxSkewSeconds`.
   */
  callerEnforcedFreshness?: boolean
}

export interface VerifiedHookDelivery {
  readonly id: string
  /** Signed Unix seconds as a decimal string. */
  readonly timestamp: string
  readonly source: string
  readonly type: string
  readonly time: string
  readonly dataschema: string
  readonly body: Buffer
}

/**
 * Authenticate one exact Base Registry Engine Standard Webhooks delivery. The
 * delivery time must be within 300 seconds of the receiver clock unless
 * `maxSkewSeconds` or `callerEnforcedFreshness` says otherwise; a time outside
 * the window is refused with code `stale-delivery`. Deduplicate on source and id
 * before acting on the body.
 */
export declare function verifyHookDelivery(input: HookDeliveryInput): VerifiedHookDelivery

/**
 * Project one record revision into the event record view. `argumentsJson` is a
 * JSON object with `registryRevision`, `recordType`, `descriptor`, `record`
 * and optional `creationRevision`, `actionReceipts` and
 * `proposalApplications`. The result is the view document as JSON text.
 * Failures carry kind `event-record` and one of the codes `not-an-event-record`,
 * `unsupported-version`, `malformed-descriptor`, `wrong-record-evidence`,
 * `revision-mismatch`, `incompatible-metadata` or `invalid-input`.
 */
export declare function eventRecordView(argumentsJson: string): string

export interface PrivateJwk {
  readonly kty: string
  readonly kid: string
  readonly alg: string
  readonly [member: string]: JsonValue
}

export interface PrivateKeyJwtConfig {
  tokenEndpoint: string
  clientId: string
  clientKey: PrivateJwk
  /**
   * The authorization server's issuer identifier, exactly as its metadata
   * publishes it. The client assertion names it as its only audience
   * (RFC 10070 section 4). This is not the `resource` of the token request.
   */
  audience: string
  /**
   * The RFC 8707 resource indicator the token is requested for: the resource
   * server's registered identifier, not a URL to fetch.
   */
  resource?: string
  /**
   * The scopes requested for the token, sent as one space-delimited `scope`
   * parameter. A requested scope may narrow the client's registered
   * permission set; it can never widen it.
   */
  scopes?: ReadonlyArray<string>
  assertionLifetimeSeconds?: SafeInteger
  refreshMarginSeconds?: SafeInteger
  attemptTimeoutMilliseconds?: SafeInteger
  connectTimeoutMilliseconds?: SafeInteger
  userAgent?: string
  trustedRootCertificates?: string
}

/** OAuth credentials are returned to the caller. Keep them out of logs and persistence. */
export class PrivateKeyJwt {
  constructor(config: PrivateKeyJwtConfig)
  /** Fresh RFC 8693 exchange. Requires resource and scopes; never shares the service cache. */
  exchange(subjectToken: string): Promise<string>
  /** Client credentials with the shared provider's bounded service-token cache. */
  bearerToken(): Promise<string>
}

/** One immutable verified person or grant context. Reconstruct after host source facts change. */
export interface ExchangeContext {
  issuer: string
  subject: string
  audience: string
  generation: string
  deadlineSeconds: SafeInteger
  grantId?: string
}

export type ExchangePrivateKeyJwtConfig = PrivateKeyJwtConfig & {
  resource: string
  scopes: ReadonlyArray<string>
}

export interface FirstPartyExchangeSource {
  key: PrivateJwk
  /** Reviewed host attributes; registry_actor_kind must be human and grant claims are refused. */
  attributes: Readonly<Record<string, JsonValue>>
}

export interface RemoteExchangeSource {
  /** Exact assertion URL supplied by the authority client, such as Casework.taskAssertionEndpoint. */
  endpoint: string
  bootstrap: ExchangePrivateKeyJwtConfig
  bootstrapResource: string
  bootstrapScope: string
  attemptTimeoutMilliseconds?: SafeInteger
  connectTimeoutMilliseconds?: SafeInteger
  userAgent?: string
  trustedRootCertificates?: string
}

export type ExchangeAuthorizationConfig =
  | { client: ExchangePrivateKeyJwtConfig; context: ExchangeContext; firstParty: FirstPartyExchangeSource }
  | { client: ExchangePrivateKeyJwtConfig; context: ExchangeContext; remote: RemoteExchangeSource }

export type BaseRegistryAuthorization =
  | { static: string }
  | { privateKeyJwt: PrivateKeyJwtConfig }
  | { exchange: ExchangeAuthorizationConfig }

export interface BaseRegistryClientConfig {
  baseUrl: string
  refuseDevelopmentPeer?: boolean
  authorization?: BaseRegistryAuthorization
  attemptTimeoutMilliseconds?: SafeInteger
  connectTimeoutMilliseconds?: SafeInteger
  maximumResponseBytes?: SafeInteger
  userAgent?: string
  trustedRootCertificates?: string
  /**
   * How many times a keyed mutation (create, patch, attachment upload or
   * delete, lifecycle action, immediate action, batch, tombstone, statistics
   * publish or withdraw) whose outcome is unknown is resent, identically and
   * under the same idempotency key, before its error is returned: a whole
   * number from 0 to 2, default 2; 0 sends it once. Any other value is a
   * `configuration` error.
   */
  maximumMutationRetries?: SafeInteger
}

export type RecordFormat = 'json' | 'json-ld'

export interface BRegStatisticalDimensionDescriptor {
  readonly field: string
  readonly vocabulary: string
  readonly codes: ReadonlyArray<string>
  /**
   * The current label of each code of a vocabulary dimension. A boolean
   * dimension has none, and `_U` has no entry.
   */
  readonly codeLabels?: Readonly<Record<string, string>>
}

export interface BRegStatisticalDisplay {
  readonly label?: string
  readonly description?: string
}

export type BRegStatisticalMeasureDescriptor = {
  readonly id: string
  readonly display?: BRegStatisticalDisplay
} & (
  | { readonly type: 'count' }
  | { readonly type: 'distinct-count'; readonly field: string }
  | { readonly type: 'sum'; readonly field: string; readonly scale: number }
  | { readonly type: 'mean'; readonly field: string; readonly scale: number }
  | { readonly type: 'ratio'; readonly numerator: string; readonly denominator: string; readonly scale: number }
  | { readonly type: 'percentile'; readonly field: string; readonly percentile: number; readonly scale: number }
)

export type BRegStatisticalContributor =
  | { readonly type: 'each-record' }
  | { readonly type: 'field'; readonly field: string }

export type BRegStatisticalDisclosure =
  | {
      readonly method: 'minimum-count-and-rounding'
      readonly contributor: BRegStatisticalContributor
    }
  | { readonly method: 'exact-public-values' }

export interface BRegStatisticalDatasetDescriptor {
  readonly id: string
  readonly unitType: string
  readonly periodKind: 'flow' | 'stock'
  readonly granularity: 'day' | 'month' | 'quarter' | 'year'
  readonly firstPeriod: string
  readonly dimensions: ReadonlyArray<BRegStatisticalDimensionDescriptor>
  readonly disclosure: BRegStatisticalDisclosure
  readonly measures?: ReadonlyArray<BRegStatisticalMeasureDescriptor>
  readonly display?: BRegStatisticalDisplay
  readonly definitionDigest: string
  readonly operations: ReadonlyArray<
    | 'read-live'
    | 'read-exact'
    | 'list-releases'
    | 'list-release-definitions'
    | 'read-released-series'
    | 'read-latest-release'
    | 'read-release-version'
    | 'publish-release'
    | 'withdraw-release'
  >
}

export interface RecordProjectionOptions {
  select?: ReadonlyArray<string> | null
  accessProfile?: string | null
  format?: RecordFormat | null
}

export interface RecordOptions extends RecordProjectionOptions {
  includeActions?: boolean | null
}

export interface ListOptions extends RecordProjectionOptions {
  limit?: SafeInteger | null
  filter?: string | null
  orderby?: string | null
  count?: boolean | null
  bbox?: BoundingBox | null
  includeActions?: boolean | null
  actions?: ReadonlyArray<string> | null
}

export interface CollectionOptions extends RecordProjectionOptions {
  limit?: SafeInteger | null
  filter?: string | null
  orderby?: string | null
  count?: boolean | null
}
export interface AsOfListOptions extends CollectionOptions { asOf: string }
export interface SnapshotListOptions extends CollectionOptions {
  snapshot?: string | null
  validAt?: string | null
}
export type BoundingBox = readonly [west: string, south: string, east: string, north: string]
export interface GeoJsonOptions {
  select?: ReadonlyArray<string> | null
  accessProfile?: string | null
}
export interface GeoJsonListOptions extends GeoJsonOptions {
  limit?: SafeInteger | null
  filter?: string | null
  orderby?: string | null
  count?: boolean | null
  bbox?: BoundingBox | null
}

export interface ListContinuation {
  route: string
  cursor: string
  format: RecordFormat
  accessProfile?: string | null
  registryIdentifier: string
  datasetIdentifier: string
  recordTypeIdentifier: string
}
export type CurrentListContinuation = ListContinuation
export interface AsOfListContinuation extends ListContinuation { asOf: string }
export interface SnapshotListContinuation extends ListContinuation {
  snapshot: string
  validAt?: string
}
export interface RelationshipListContinuation extends ListContinuation {
  rootRecordIdentifier: string
  pathRoute: string
}
export interface GeoJsonListContinuation {
  route: string
  cursor: string
  accessProfile?: string
}

export interface RegistryRecord {
  recordId: string
  revisionId: string
  domainData: Readonly<Record<string, JsonValue>>
  readonly [member: string]: JsonValue | undefined
}

/** One Record in a collection. `actions` is present when the read asked for `includeActions`. */
export type RegistryRecordItem = RegistryRecord & {
  readonly actions?: ReadonlyArray<BRegRecordActionAvailability>
}

export interface RecordMetadata {
  registryId: string
  datasetId: string
  recordTypeId: string
  readonly [member: string]: JsonValue | undefined
}

export interface RecordEnvelope {
  data: RegistryRecord
  meta: RecordMetadata
  actions?: ReadonlyArray<BRegRecordActionAvailability>
  '@context'?: string
}

export interface RecordPageInfo {
  nextCursor: string | null
  readonly [member: string]: JsonValue | undefined
}

export interface RecordCollection {
  items: ReadonlyArray<RegistryRecordItem>
  pageInfo: RecordPageInfo
  meta: RecordMetadata
  count?: SafeInteger
  actionsChecked?: ReadonlyArray<'guards'>
  '@context'?: string
}

export interface ProbeStatus { status: string }

export interface CompleteOutcome<T> {
  kind: 'complete'
  value: T
  traceId: string
  etag?: string
  location?: string
}

export interface PageOutcome<T = RecordCollection, C = ListContinuation> {
  kind: 'complete'
  value: T
  continuation?: C
  traceId: string
  etag?: string
  snapshot?: string
  validAt?: string
}

export interface RawOutcome {
  kind: 'complete'
  body: Buffer
  mediaType: string
  traceId: string
  etag?: string
  reprDigest?: string
}

/** Reserved table id carrying the dataset's grand total (no dimensions). */
export declare const STATISTICS_TOTAL_TABLE: '_total'
export type StatisticsFormat = 'json' | 'csv'
export type StatisticsReleaseStatus = 'provisional' | 'final'
export type StatisticsReleaseSelection = 'any' | 'final'
export type StatisticsOperation =
  | 'read-live'
  | 'read-exact'
  | 'read-released-series'
  | 'read-latest-release'
  | 'read-release-version'
/** One statistics read with an optional table and cell selection, as a batch item carries it. */
export interface StatisticsRead {
  dataset: string
  operation: StatisticsOperation
  accessProfile?: string | null
  /** Read releases stored under an earlier definition digest (release operations only). */
  definitionDigest?: string | null
  from?: string | null
  to?: string | null
  status?: 'final' | null
  period?: string | null
  version?: SafeInteger | null
  /** Published table id (use STATISTICS_TOTAL_TABLE for '_total'); required for CSV and dimension selections. */
  table?: string | null
  /** Measure ids to keep; 1 to 32. */
  measure?: string[]
  /** Codes to keep per dimension field id; 1 to 32 each. Requires table and a dimension of that table. */
  dimension?: Record<string, string[]>
}
export type StatisticsWithdrawalReason =
  | 'computation-error'
  | 'source-data-error'
  | 'disclosure-risk'

export interface PatchOperation {
  op: 'add' | 'replace' | 'test'
  field: string
  value: JsonValue
}

export interface RemovePatchOperation {
  op: 'remove'
  field: string
}

/** Exact validated JSON text, serialized before conversion to JavaScript numbers.
 * Decode with a lossless JSON library if inspecting values outside the safe integer range.
 * Decimal fields remain fixed-scale JSON strings. */
export interface JsonOutcome<C = ListContinuation> {
  kind: 'complete'
  valueJson: string
  continuation?: C
  traceId: string
  etag?: string
  location?: string
  snapshot?: string
  validAt?: string
}

export type GeoJsonPosition = readonly [longitude: number, latitude: number]
export interface GeoJsonPoint {
  readonly type: 'Point'
  readonly coordinates: GeoJsonPosition
}
export interface GeoJsonPolygon {
  readonly type: 'Polygon'
  readonly coordinates: ReadonlyArray<ReadonlyArray<GeoJsonPosition>>
}
export interface GeoJsonMultiPolygon {
  readonly type: 'MultiPolygon'
  readonly coordinates: ReadonlyArray<ReadonlyArray<ReadonlyArray<GeoJsonPosition>>>
}
export type GeoJsonGeometry = GeoJsonPoint | GeoJsonPolygon | GeoJsonMultiPolygon
export interface GeoJsonFeature {
  readonly type: 'Feature'
  readonly id: string
  readonly geometry: GeoJsonGeometry | null
  readonly properties: Readonly<Record<string, JsonValue>>
  readonly registry: { readonly revision: SafeInteger }
}
export interface GeoJsonFeatureCollection {
  readonly type: 'FeatureCollection'
  readonly features: ReadonlyArray<GeoJsonFeature>
  readonly numberReturned: SafeInteger
  readonly registry: {
    readonly pageInfo: { readonly nextCursor: string | null }
    readonly count?: SafeInteger
  }
}

export interface BRegFieldDescriptor {
  readonly id: string
  readonly apiName: string
  readonly label: string
  readonly schemaJson: string
  readonly required: boolean
  readonly nullable: boolean
  readonly readOnly: boolean
  readonly removable: boolean
  readonly referenceTargetRecordType: string | null
  readonly codeLabels: Readonly<Record<string, string>>
  readonly storageValidation: {
    readonly kind: string
    readonly pattern: string
  } | null
  readonly reference: {
    readonly name: string | null
    readonly cardinality: 'one' | 'optional-one' | 'many' | null
    readonly inverseName: string | null
    readonly manualEntry: boolean
    readonly targetRecordType: string | null
    readonly operations: ReadonlyArray<{
      readonly operationId: string
      readonly accessProfile: string
      readonly labelFields: ReadonlyArray<string>
    }>
  } | null
}
export interface BRegQueryField {
  readonly id: string
  readonly apiName: string
  readonly operators?: ReadonlyArray<string>
  readonly directions?: ReadonlyArray<string>
}
export interface BRegQueryDescriptor {
  readonly kind: string
  readonly selectableFields: ReadonlyArray<BRegQueryField>
  readonly filterableFields: ReadonlyArray<BRegQueryField>
  readonly sortableFields: ReadonlyArray<BRegQueryField>
  readonly allowCount: boolean
  readonly defaultPageSize: number
  readonly maximumPageSize: number
  readonly maximumFilterClauses: number
  readonly maximumInValues: number
  readonly pagination: { readonly parameter: string; readonly responsePath: string; readonly exclusive: boolean }
  readonly temporal: JsonObject | null
  readonly requiredFilters?: ReadonlyArray<{ readonly fields: ReadonlyArray<string>; readonly minimumLength?: number }>
  readonly spatialQueries?: {
    readonly bbox: {
      readonly geometryProperty: string
      readonly maximumLongitudeSpanDegrees: number
      readonly maximumLatitudeSpanDegrees: number
      readonly coordinateReferenceSystem: string
      readonly semantics: string
    } | null
  }
}
export interface BRegLookupSelectorFieldDescriptor {
  readonly id: string
  readonly apiName: string
  readonly label: string
  readonly schemaJson: string
  readonly required: boolean
}
export interface BRegLookupSelectorDescriptor {
  readonly id: string
  readonly label: string
  readonly valueOrigin: string
  readonly fields: ReadonlyArray<BRegLookupSelectorFieldDescriptor>
  readonly requestFields: ReadonlyArray<string>
}
export interface BRegOperationDescriptor {
  readonly id: string
  readonly method: string
  readonly path: string
  readonly kind: string
  readonly sourceRecordType: string
  readonly responseRecordType: string
  readonly accessProfile: string
  readonly recordTypeLabel: string
  readonly titleFields: ReadonlyArray<string>
  readonly requiredCapabilities: ReadonlyArray<string>
  readonly fields: ReadonlyArray<BRegFieldDescriptor>
  readonly readableFields: ReadonlyArray<string>
  readonly createWritableFields: ReadonlyArray<string>
  readonly patchWritableFields: ReadonlyArray<string>
  readonly query: BRegQueryDescriptor | null
  readonly selectors: ReadonlyArray<BRegLookupSelectorDescriptor>
  readonly readPath: { readonly id: string; readonly label: string } | null
  readonly request: {
    readonly fieldNames: string | null
    readonly queryParameters: ReadonlyArray<string>
    readonly body: string | null
    readonly contentType: string | null
    readonly schemaJson: string | null
    readonly idempotencyKeyRequired: boolean | null
    readonly ifMatchRequired: boolean | null
    readonly mutationSemantics: string | null
    readonly patchPathPrefix: string | null
    readonly patchOperations: ReadonlyArray<string>
    readonly removeSemantics: string | null
    readonly maximumItems: SafeInteger | null
    readonly maximumBodyBytes: SafeInteger | null
    readonly allowCreate: boolean | null
    readonly allowPatch: boolean | null
  }
}

export interface BRegProposalActionDescriptor {
  readonly actionId: string
  readonly accessProfile: string
  /** The Proposal party this entry is bound to; absent for an entry bound to no party. */
  readonly party?: BRegProposalPartyRole
  readonly operations: ReadonlyArray<string>
  readonly readableInputs: ReadonlyArray<string>
  /**
   * The inputs this entry may set through Start, Edit, Revise or Rebase;
   * absent from a server that predates the member. Empty when it writes none.
   */
  readonly writableInputs?: ReadonlyArray<string>
  readonly readableContextFields: ReadonlyArray<string>
}

/** One document an attachment slot accepts. An upload states one, and the reviewer confirms it. */
export interface BRegAttachmentDocumentType {
  readonly id: string
  readonly label: string
}

export interface BRegActionAttachmentDescriptor {
  readonly id: string
  readonly label?: string
  readonly description?: string
  readonly documentTypes?: ReadonlyArray<BRegAttachmentDocumentType>
  readonly required: boolean
  readonly contentTypes: ReadonlyArray<string>
  readonly maximumBytes: SafeInteger
}

export interface BRegActionDescriptor {
  readonly messages: {readonly maximumCount: number; readonly maximumTextBytes: 2000} | null
  readonly additionalForms: Readonly<Record<string, BRegActionDescriptor["inputs"]>>
  readonly attachments: ReadonlyArray<BRegActionAttachmentDescriptor>
  /**
   * The JSON Schema of what Submit requires of a complete Proposal, over
   * `{input, attachments}`. `null` for an immediate Action or a server that
   * predates it.
   */
  readonly submissionSchema: Readonly<Record<string, unknown>> | null
  readonly apiName: string
  readonly revision: string
  readonly display: Readonly<{label?: string; description?: string}>
  readonly mode: 'immediate' | 'proposal'
  /**
   * Whether a Proposal request is reviewed before application. `null` for an
   * immediate Action or a server that predates it; a future value is served
   * as received.
   */
  readonly review: 'none' | 'required' | (string & {}) | null
  /**
   * Whether an accepted Proposal request is applied automatically or waits for
   * a manual Apply. `null` for an immediate Action or a server that predates
   * it; a future value is served as received.
   */
  readonly application: 'manual' | 'automatic' | (string & {}) | null
  readonly id: string
  readonly inputMode: string | null
  readonly maximumInputStringBytes: SafeInteger | null
  readonly inputs: ReadonlyArray<{
    readonly id: string
    readonly apiName: string
    readonly fieldTypeJson: string
    readonly label: string
    readonly description: string | null
    readonly schemaJson: string
    readonly required: boolean
    readonly nullable: boolean | null
    readonly classification: string
  }>
  readonly referenceInputs: ReadonlyArray<{
    readonly input: string
    readonly apiName: string
    readonly targetRecordType: string
  }>
  readonly requiredConditionKeys: ReadonlyArray<string>
  /** The input that names the person a Proposal is about, or `null` when the Action declares none. */
  readonly subjectInput: string | null
  /**
   * The inputs the selected profile may set, or `null` for an immediate Action
   * or a server that predates the member.
   */
  readonly writableInputs: ReadonlyArray<string> | null
  readonly resultEffects: ReadonlyArray<{
    readonly effect: string
    readonly recordType: string
    readonly operation: string
  }>
  readonly accessProfile: string
  readonly invokePath: string | null
  readonly targetConditionsPath: string | null
  readonly availabilityPath: string | null
  readonly bounds: {
    readonly maximumTargets: SafeInteger
    readonly maximumFieldMutations: SafeInteger
    readonly maximumSnapshotBytes: SafeInteger
  }
}

export interface BRegActionReceipt {
  readonly action: string
  readonly applicationId: string
  readonly actingFor?: string
  readonly results: Readonly<Record<string, {
    readonly recordType: string
    readonly recordId: string
    readonly revision: SafeInteger
  }>>
}

export type BRegAvailabilityStage =
  | 'authority'
  | 'guards'
  | 'input-rules'
  | 'plan'
  | 'record-rules'
  | 'write-boundary'
  | 'uniqueness'
  | 'identifiers'
  | 'attachments'
  | 'evidence'

export type BRegNotCheckedReason =
  | 'dry-run'
  | 'external-call'
  | 'earlier-refusal'
  | 'not-disclosed'
  | 'input-required'

export type BRegActionAvailabilityReason =
  | 'guard-not-satisfied'
  | 'input-rule-failed'
  | 'plan-refused'
  | 'record-rule-failed'
  | 'outside-boundary'
  | 'input-required'
  | 'not-disclosed'
  | 'external-call'
  | 'dry-run'

export interface BRegActionAvailability {
  readonly available: boolean | null
  readonly reason?: BRegActionAvailabilityReason
  readonly code?: string
  readonly label?: string
  readonly observedRevision: number | null
  readonly checked: ReadonlyArray<BRegAvailabilityStage>
  readonly notChecked: Readonly<Partial<Record<BRegAvailabilityStage, BRegNotCheckedReason>>>
  readonly missingInputs?: ReadonlyArray<string>
}

export interface BRegRecordActionAvailability {
  readonly action: string
  readonly kind: 'immediate' | 'proposal'
  readonly availability: BRegActionAvailability | {
    readonly available: boolean | null
    readonly reason?: 'guard-not-satisfied' | 'input-required' | 'not-disclosed'
    readonly code?: string
    readonly label?: string
  }
}

export interface BRegBatchCreateItem {
  readonly operation: 'create'
  readonly data: JsonObject
}
export interface BRegBatchPatchItem {
  readonly operation: 'patch'
  readonly recordId: string
  readonly ifMatch: string
  readonly patch: ReadonlyArray<PatchOperation | RemovePatchOperation>
}
export type BRegBatchItem = BRegBatchCreateItem | BRegBatchPatchItem
export type BRegChangeContext =
  | {
      readonly kind: 'change'
      readonly reasonText?: string
      readonly sourceReferences?: ReadonlyArray<string>
    }
  | {
      readonly kind: 'correction'
      readonly reasonCode: string
      readonly reasonText?: string
      readonly sourceReferences?: ReadonlyArray<string>
    }
export interface BRegBatchInput {
  readonly items: ReadonlyArray<BRegBatchItem>
  readonly changeContext?: BRegChangeContext
}
export interface BRegBatchResult {
  readonly operation: 'create' | 'patch'
  readonly record: {
    readonly recordId: string
    readonly revisionId: string
    readonly domainData: Readonly<Record<string, JsonValue>>
  }
  readonly etag: string
}

export interface BRegBatchReceipt {
  readonly snapshot: string
  readonly results: ReadonlyArray<BRegBatchResult>
}

export type BRegIngestionOperation = 'create' | 'patch'
export type BRegIngestionRunStatus = 'open' | 'complete' | 'cancelled' | 'blocked'
export type BRegIngestionAttemptOutcome =
  | 'committed'
  | 'replayed'
  | 'invalidItem'
  | 'refused'
  | 'bindingChanged'
  | 'importAuthorityClosed'
  | 'chunkMismatch'
  | 'runNotOpen'
  | 'unavailable'

/** The whole-input announcement that opens one durable ingestion run. */
export interface BRegIngestionRunInput {
  operation: BRegIngestionOperation
  profileId: string
  packageRevision: string
  schemaFingerprint: string
  /** Lowercase SHA-256 of the complete raw source input. */
  inputDigest: string
  inputLength: SafeInteger
  itemCount: SafeInteger
  chunkCount: SafeInteger
  /** The only accepted value is `greedy-canonical-http-batch-v1`. */
  chunkAlgorithmVersion: string
}

export interface BRegIngestionRunListInput {
  accessProfile?: string | null
  limit?: SafeInteger | null
  cursor?: string | null
  status?: BRegIngestionRunStatus | null
  inputDigest?: string | null
}

export interface BRegIngestionAttempt {
  readonly outcome: BRegIngestionAttemptOutcome
  readonly chunkIndex: SafeInteger | null
}

/** Value-free durable state of one ingestion run: no source rows, no record values. */
export interface BRegIngestionRun {
  readonly runId: string
  readonly status: BRegIngestionRunStatus
  readonly blockedReason: string | null
  readonly recordType: string
  readonly operation: BRegIngestionOperation
  readonly profileId: string
  readonly packageRevision: string
  readonly schemaFingerprint: string
  readonly inputDigest: string
  readonly inputLength: SafeInteger
  readonly itemCount: SafeInteger
  readonly chunkCount: SafeInteger
  readonly chunkAlgorithmVersion: string
  readonly maximumItems: SafeInteger
  readonly maximumBytes: SafeInteger
  readonly nextChunkIndex: SafeInteger
  readonly committedItems: SafeInteger
  readonly committedPrefixDigest: string
  readonly lastAttempt: BRegIngestionAttempt | null
  readonly createdAt: string
  readonly updatedAt: string
  readonly complete: boolean
}

export interface BRegIngestionRunPage {
  readonly runs: ReadonlyArray<BRegIngestionRun>
  readonly hasMore: boolean
  readonly nextCursor: string | null
}

export type BRegIngestionReceiptBatch = BRegBatchReceipt

export interface BRegIngestionChunkReceipt {
  readonly chunkIndex: SafeInteger
  readonly digest: string
  readonly replayed: boolean
  readonly erased: boolean
  readonly batch: BRegIngestionReceiptBatch
}

export interface BRegIngestionChunkSubmission {
  readonly run: BRegIngestionRun
  readonly receipt: BRegIngestionChunkReceipt
}

/**
 * One bounded, digest-bound chunk of an ingestion run. The chunk digest is
 * derived in Rust from the exact canonical batch body the items hash to.
 */
export declare class BRegIngestionChunk {
  private constructor()
  private readonly __opaque: void
  readonly chunkIndex: SafeInteger
  readonly itemCount: SafeInteger
  readonly digest: string
  readonly prefixDigest: string
}

/**
 * Accumulate the raw source bytes of one ingestion input and derive the
 * rolling prefix digest the run binds: the lowercase SHA-256 of everything
 * absorbed through the end of the current chunk. The digest of an empty
 * accumulation is `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.
 */
export declare class BRegIngestionPrefixDigest {
  constructor()
  update(data: Buffer): void
  digest(): string
}

/**
 * Encode one ingestion chunk submission: derive its digest in Rust and bind
 * the announced prefix digest into the exact wire body. `items` are the same
 * batch items the entity's atomic batch route executes.
 */
export declare function encodeIngestionChunk(
  chunkIndex: SafeInteger,
  items: ReadonlyArray<BRegBatchItem>,
  prefixDigest: string,
): BRegIngestionChunk

/** Opaque write authority selected from metadata fetched by this client source. */
export declare class BRegCreateBinding {
  private constructor()
  private readonly __opaque: void
}
/** Opaque write authority selected from metadata fetched by this client source. */
export declare class BRegPatchBinding {
  private constructor()
  private readonly __opaque: void
}
/** Opaque authority for one metadata-selected immediate action. */
export declare class BRegActionBinding {
  private constructor()
  private readonly __opaque: void
}
/** Opaque target conditions obtained for one selected action and input set. */
export declare class BRegActionTargetConditions {
  private constructor()
  private readonly __opaque: void
  readonly preconditionKeys: ReadonlyArray<string>
  readonly valueJson: string
  readonly traceId: string
}
/** Opaque authority for one metadata-selected Tombstone operation. */
export declare class BRegTombstoneBinding {
  private constructor()
  private readonly __opaque: void
}
/** Opaque authority for one metadata-selected atomic Batch operation. */
export declare class BRegBatchBinding {
  private constructor()
  private readonly __opaque: void
}

/**
 * Inert bounded immediate-action evidence: inputs, saved target conditions,
 * and the idempotency key. Persist these bytes with owner-only access before
 * invoking.
 */
export declare class BRegPreparedAction {
  private constructor()
  private readonly __opaque: void
  static fromBytes(bytes: Buffer): BRegPreparedAction
  toBytes(): Buffer
}

/** Inert bounded Create evidence. Persist these bytes with owner-only access. */
export declare class BRegPreparedCreate {
  private constructor()
  private readonly __opaque: void
  static fromBytes(bytes: Buffer): BRegPreparedCreate
  toBytes(): Buffer
}

/** Revalidated action invocation and key. It still requires fresh metadata authority to send. */
export declare class BRegRecoveredAction {
  private constructor()
  private readonly __opaque: void
}

/** Revalidated Create request. It still requires fresh metadata authority to send. */
export declare class BRegRecoveredCreate {
  private constructor()
  private readonly __opaque: void
}

/** Caller-filtered metadata bound to the exact client source that fetched it. */
export declare class BRegMetadata {
  selectProposals(profile: string): BRegProposalCollection
  selectProposalGet(profile: string): BRegProposalGetBinding
  selectProposalReviewContext(profile: string, action: string): BRegProposalReviewBinding
  selectProposalReviewStatus(profile: string, action: string): BRegProposalReviewBinding
  private constructor()
  private readonly __opaque: void
  readonly operations: ReadonlyArray<BRegOperationDescriptor>
  readonly proposalActions: ReadonlyArray<BRegProposalActionDescriptor>
  readonly actions: ReadonlyArray<BRegActionDescriptor>
  readonly actionsJson: string | null
  /** Validated caller-filtered inert descriptions. They never grant entity authority. */
  readonly statisticalDatasets: ReadonlyArray<BRegStatisticalDatasetDescriptor> | null
  readonly registryIdentifier: string
  readonly registryVersion: string
  readonly registryRevision: string
  readonly traceId: string
  readonly etag: string | null
  selectCreate(operationIdentifier: string, expectedProfile: string): BRegCreateBinding
  selectPatch(operationIdentifier: string, expectedProfile: string): BRegPatchBinding
  selectAction(actionIdentifier: string, expectedProfile: string): BRegActionBinding
  selectTombstone(recordTypeIdentifier: string, expectedProfile: string): BRegTombstoneBinding
  selectBatch(recordTypeIdentifier: string, expectedProfile: string): BRegBatchBinding
  /** The event record descriptor declared for a record type, as JSON text. */
  eventRecordDescriptor(recordType: string): string
}

/** Bounded declared identifiers; absent when any referenced field is unreadable. */
export type BRegConstraintViolation = {
  readonly recordType: string
  readonly constraintId: string
} & ({
  readonly constraintKind: 'compare'
  readonly left: string
  readonly right: string
} | {
  readonly constraintKind: 'int-range' | 'vocabulary'
  readonly field: string
})

export interface BRegFieldRuleConstraint {
  readonly recordType: string
  readonly constraintId: string
  readonly field?: string
  readonly left?: string
  readonly right?: string
}

export interface BaseRegistryClientFailure extends Error {
  readonly kind: string
  readonly code?: string
  readonly problemType?: string
  readonly refusalCode?: string
  readonly reasonCode?: string
  readonly guardReason?: string
  readonly fieldPath?: string
  readonly constraint?: BRegConstraintViolation
  readonly rule?: string
  readonly fieldRuleConstraint?: BRegFieldRuleConstraint
  readonly status?: number
  readonly traceId?: string
  readonly transportKind?: string
  readonly tokenKind?: string
  /**
   * Whether the request may have taken effect although this error was raised:
   * a timeout or broken exchange after sending, an unusable answer, or a 5xx
   * other than `action.handler-failed` and
   * `statistical-dataset.domain-violation`, which the engine returns only with
   * the attempt rolled back. When true, recover a keyed mutation by sending it
   * again under the same idempotency key; a new key could apply it twice.
   * False for a configuration or request defect, a credential the token
   * provider could not supply, a connection never established, and every 4xx
   * refusal. It is false for `410 idempotency.expired` too, but there an
   * earlier attempt under the key committed and only its held response is
   * gone: read the resource before choosing a new key.
   */
  readonly outcomeUnknown: boolean
}

export declare class BaseRegistryClientError extends Error implements BaseRegistryClientFailure {
  readonly kind: string
  readonly code?: string
  readonly problemType?: string
  readonly refusalCode?: string
  readonly reasonCode?: string
  readonly guardReason?: string
  readonly fieldPath?: string
  readonly constraint?: BRegConstraintViolation
  readonly rule?: string
  readonly fieldRuleConstraint?: BRegFieldRuleConstraint
  readonly status?: number
  readonly traceId?: string
  readonly transportKind?: string
  readonly tokenKind?: string
  /**
   * Whether the request may have taken effect although this error was raised:
   * a timeout or broken exchange after sending, an unusable answer, or a 5xx
   * other than `action.handler-failed` and
   * `statistical-dataset.domain-violation`, which the engine returns only with
   * the attempt rolled back. When true, recover a keyed mutation by sending it
   * again under the same idempotency key; a new key could apply it twice.
   * False for a configuration or request defect, a credential the token
   * provider could not supply, a connection never established, and every 4xx
   * refusal. It is false for `410 idempotency.expired` too, but there an
   * earlier attempt under the key committed and only its held response is
   * gone: read the resource before choosing a new key.
   */
  readonly outcomeUnknown: boolean
}

export declare class BaseRegistryClient {
  startProposal(binding: BRegActionBinding, inputs: JsonObject, key: string): Promise<BRegProposal>
  getProposal(binding: BRegProposalGetBinding, id: string, request?: ReadRequestOptions): Promise<BRegProposal>
  readProposal(proposal: BRegProposal, request?: ReadRequestOptions): Promise<BRegProposal>
  /** Read one retained submission version under the access profile of the Proposal's self link. */
  readProposalSubmission(proposal: BRegProposal, version: number, request?: ReadRequestOptions): Promise<CompleteOutcome<BRegProposalSubmission>>
  listProposals(collection: BRegProposalCollection, query: JsonObject, request?: ReadRequestOptions): Promise<BRegProposalPage>
  /** Exact JSON query; retains the metadata-selected collection and bounded pagination. */
  listProposalsJson(collection: BRegProposalCollection, queryJson: string, request?: ReadRequestOptions): Promise<BRegProposalPage>
  /**
   * Bind an available transition without I/O. Throws locally when the operation
   * is not a legal transition from the Proposal's observed state; `cancel` is
   * prepared only for a Draft or Submitted Proposal, so cancelling an Applied or
   * Cancelled Proposal never reaches the server. Call the HTTP route directly to
   * exercise the server's terminal-state refusal.
   */
  prepareProposal(proposal: BRegProposal, operation: BRegProposalTransition, body: JsonObject, key: string): BRegPreparedProposal
  /** Exact JSON body; preserves integer values and the same lifecycle authority and recovery contract. */
  prepareProposalJson(proposal: BRegProposal, operation: BRegProposalTransition, bodyJson: string, key: string): BRegPreparedProposal
  recoverProposal(proposal: BRegProposal, attempt: BRegPreparedProposal): BRegPreparedProposal
  executeProposal(attempt: BRegPreparedProposal): Promise<BRegProposal>
  constructor(config: BaseRegistryClientConfig)
  health(): Promise<CompleteOutcome<ProbeStatus>>
  ready(): Promise<CompleteOutcome<ProbeStatus>>
  openapi(accessProfile?: string | null): Promise<RawOutcome>
  registryMetadata(accessProfile?: string | null, request?: ReadRequestOptions): Promise<RawOutcome>
  /**
   * The first revision of a record as
   * `{recordType, recordId, revision, createdAt}` JSON text, or null when the
   * caller may not read it (403 or 404).
   */
  eventRecordCreationRevision(recordRoute: string, recordId: string, accessProfile?: string | null, request?: ReadRequestOptions): Promise<string | null>
  statisticsLive(dataset: string, from?: string | null, to?: string | null, accessProfile?: string | null, format?: StatisticsFormat | null): Promise<RawOutcome>
  statisticsExact(dataset: string, from: string, to: string, accessProfile?: string | null, format?: StatisticsFormat | null): Promise<RawOutcome>
  statisticsReleases(dataset: string, limit?: SafeInteger | null, cursor?: string | null, accessProfile?: string | null, definitionDigest?: string | null): Promise<RawOutcome>
  statisticsReleaseDefinitions(dataset: string, accessProfile?: string | null): Promise<RawOutcome>
  statisticsLatestRelease(dataset: string, period: string, selection: StatisticsReleaseSelection, accessProfile?: string | null, format?: StatisticsFormat | null): Promise<RawOutcome>
  statisticsReleaseVersion(dataset: string, period: string, version: SafeInteger, accessProfile?: string | null, format?: StatisticsFormat | null): Promise<RawOutcome>
  statisticsReleaseSeries(dataset: string, from: string, to: string, selection: StatisticsReleaseSelection, accessProfile?: string | null, format?: StatisticsFormat | null): Promise<RawOutcome>
  statisticsRead(read: StatisticsRead, format?: StatisticsFormat | null): Promise<RawOutcome>
  statisticsBatchRead(reads: StatisticsRead[]): Promise<RawOutcome>
  statisticsPublish(dataset: string, period: string, status: StatisticsReleaseStatus, accessProfile: string, idempotencyKey: string): Promise<RawOutcome>
  statisticsReleaseDryRun(dataset: string, period: string, status: StatisticsReleaseStatus, accessProfile: string): Promise<RawOutcome>
  statisticsWithdraw(dataset: string, period: string, version: SafeInteger, reason: StatisticsWithdrawalReason, accessProfile: string, idempotencyKey: string): Promise<RawOutcome>
  registryContract(accessProfile?: string | null, request?: ReadRequestOptions): Promise<BRegMetadata>
  recordSchema(recordTypeIdentifier: string, accessProfile?: string | null, request?: ReadRequestOptions): Promise<RawOutcome>
  recordRevisions(recordRoute: string, recordId: string, accessProfile?: string | null, request?: ReadRequestOptions): Promise<RawOutcome>
  /** Download one record attachment slot. The bytes are returned only when they match the service's `Repr-Digest`. */
  downloadRecordAttachment(recordRoute: string, recordId: string, slot: string, accessProfile?: string | null): Promise<RawOutcome>
  getRecordRevision(recordRoute: string, recordId: string, revision: SafeInteger, options?: RecordProjectionOptions | null, request?: ReadRequestOptions): Promise<RawOutcome>
  getRecords(recordRoute: string, recordIds: ReadonlyArray<string>, accessProfile?: string | null, accessReason?: string | null, request?: ReadRequestOptions): Promise<CompleteOutcome<ReadonlyArray<BatchGetItem>>>
  getRecord(recordRoute: string, recordId: string, options?: RecordOptions | null, request?: ReadRequestOptions): Promise<CompleteOutcome<RecordEnvelope>>
  listRecords(recordRoute: string, options?: ListOptions | null, request?: ReadRequestOptions): Promise<PageOutcome>
  continueList(continuation: ListContinuation, request?: ReadRequestOptions): Promise<PageOutcome>
  getGeoJsonRecord(recordRoute: string, recordId: string, options?: GeoJsonOptions | null): Promise<CompleteOutcome<GeoJsonFeature>>
  listGeoJsonRecords(recordRoute: string, options?: GeoJsonListOptions | null): Promise<PageOutcome<GeoJsonFeatureCollection, GeoJsonListContinuation>>
  continueGeoJsonList(continuation: GeoJsonListContinuation): Promise<PageOutcome<GeoJsonFeatureCollection, GeoJsonListContinuation>>
  listCurrentRecords(recordRoute: string, options?: CollectionOptions | null): Promise<PageOutcome<RecordCollection, CurrentListContinuation>>
  continueCurrentList(continuation: CurrentListContinuation): Promise<PageOutcome<RecordCollection, CurrentListContinuation>>
  listRecordsAsOf(recordRoute: string, options: AsOfListOptions): Promise<PageOutcome<RecordCollection, AsOfListContinuation>>
  continueAsOfList(continuation: AsOfListContinuation): Promise<PageOutcome<RecordCollection, AsOfListContinuation>>
  listSnapshotRecords(recordRoute: string, options?: SnapshotListOptions | null): Promise<PageOutcome<RecordCollection, SnapshotListContinuation>>
  continueSnapshotList(continuation: SnapshotListContinuation): Promise<PageOutcome<RecordCollection, SnapshotListContinuation>>
  listRelationshipRecords(recordRoute: string, recordId: string, pathRoute: string, options?: CollectionOptions | null): Promise<PageOutcome<RecordCollection, RelationshipListContinuation>>
  continueRelationshipList(continuation: RelationshipListContinuation): Promise<PageOutcome<RecordCollection, RelationshipListContinuation>>
  lookupRecord(recordRoute: string, selector: string, values?: JsonObject | null, options?: RecordProjectionOptions | null, request?: ReadRequestOptions): Promise<CompleteOutcome<RecordEnvelope>>
  actionTargetConditions(binding: BRegActionBinding, inputs: JsonObject): Promise<BRegActionTargetConditions>
  actionTargetConditionsJson(binding: BRegActionBinding, inputsJson: string): Promise<BRegActionTargetConditions>
  actionAvailability(binding: BRegActionBinding, targetInput: string, inputs: JsonObject, request?: ReadRequestOptions): Promise<CompleteOutcome<BRegActionAvailability>>
  actionAvailabilityJson(binding: BRegActionBinding, targetInput: string, inputsJson: string, request?: ReadRequestOptions): Promise<JsonOutcome>
  invokeAction(binding: BRegActionBinding, inputs: JsonObject, idempotencyKey: string, conditions?: BRegActionTargetConditions | null): Promise<CompleteOutcome<BRegActionReceipt>>
  invokeActionJson(binding: BRegActionBinding, inputsJson: string, idempotencyKey: string, conditions?: BRegActionTargetConditions | null): Promise<JsonOutcome>
  /** Validate and retain one invocation before any I/O, for recovery after a lost response. */
  prepareAction(binding: BRegActionBinding, inputs: JsonObject, idempotencyKey: string, conditions?: BRegActionTargetConditions | null): BRegPreparedAction
  prepareActionJson(binding: BRegActionBinding, inputsJson: string, idempotencyKey: string, conditions?: BRegActionTargetConditions | null): BRegPreparedAction
  /** Revalidate saved evidence against fresh authority and the original inputs and key. Performs no I/O. */
  recoverAction(binding: BRegActionBinding, prepared: BRegPreparedAction, inputs: JsonObject, idempotencyKey: string): BRegRecoveredAction
  recoverActionJson(binding: BRegActionBinding, prepared: BRegPreparedAction, inputsJson: string, idempotencyKey: string): BRegRecoveredAction
  executeRecoveredAction(binding: BRegActionBinding, recovered: BRegRecoveredAction): Promise<CompleteOutcome<BRegActionReceipt>>
  executeRecoveredProposalStart(binding: BRegActionBinding, recovered: BRegRecoveredAction): Promise<BRegProposal>
  downloadProposalAttachment(proposal: BRegProposal, slot: string): Promise<RawOutcome>
  answerProposalAsk(proposal: BRegProposal, askId: string, body: BRegProposalAnswerRequest, key: string): Promise<BRegProposal>
  downloadProposalAddition(proposal: BRegProposal, addition: string): Promise<RawOutcome>
  sendProposalMessage(proposal: BRegProposal, text: string, key: string): Promise<BRegProposal>
  listProposalMessages(proposal: BRegProposal, cursor?: string | null, limit?: number): Promise<BRegMessagePageOutcome>
  markProposalMessagesRead(proposal: BRegProposal, through: string): Promise<BRegProposal | null>
  sendProposalMessageFromReview(binding: BRegProposalReviewBinding, context: BRegProposalReviewDocument, text: string, key: string): Promise<BRegReviewMessageOutcome>
  listProposalMessagesFromReview(binding: BRegProposalReviewBinding, context: BRegProposalReviewDocument, cursor?: string | null, limit?: number): Promise<BRegMessagePageOutcome>
  markProposalMessagesReadFromReview(binding: BRegProposalReviewBinding, context: BRegProposalReviewDocument, through: string): Promise<BRegReviewMarkReadOutcome>
  addProposalFormEntry(proposal: BRegProposal, formId: string, input: JsonObject, key: string): Promise<BRegProposal>
  addProposalAddition(proposal: BRegProposal, slot: string, contentType: string, bytes: Buffer, key: string): Promise<BRegProposal>
  readProposalReviewStatus(proposal: BRegProposal, request?: ReadRequestOptions): Promise<CompleteOutcome<BRegProposalReviewDocument>>
  readProposalReviewStatusWithProgress(proposal: BRegProposal, request?: ReadRequestOptions): Promise<CompleteOutcome<BRegProposalReviewDocument>>
  readProposalReviewContext(proposal: BRegProposal, request?: ReadRequestOptions): Promise<CompleteOutcome<BRegProposalReviewDocument>>
  readProposalReviewContextBatch(binding: BRegProposalReviewBinding, ids: string[], request?: ReadRequestOptions): Promise<CompleteOutcome<Array<BRegProposalReviewDocument | null>>>
  readProposalReviewById(binding: BRegProposalReviewBinding, id: string, request?: ReadRequestOptions): Promise<CompleteOutcome<BRegProposalReviewDocument>>
  downloadProposalReviewDocument(binding: BRegProposalReviewBinding, context: BRegProposalReviewDocument, field: string): Promise<RawOutcome>
  uploadProposalAttachment(proposal: BRegProposal, slot: string, contentType: string, bytes: Buffer, key: string, documentType?: string): Promise<BRegProposal>
  deleteProposalAttachment(proposal: BRegProposal, slot: string, key: string): Promise<BRegProposal>
  executeRecoveredActionJson(binding: BRegActionBinding, recovered: BRegRecoveredAction): Promise<JsonOutcome>
  createRecord(binding: BRegCreateBinding, data: JsonObject, idempotencyKey: string, format?: RecordFormat | null): Promise<CompleteOutcome<RecordEnvelope>>
  prepareCreate(binding: BRegCreateBinding, data: JsonObject, idempotencyKey: string, format?: RecordFormat | null): BRegPreparedCreate
  prepareCreateJson(binding: BRegCreateBinding, dataJson: string, idempotencyKey: string, format?: RecordFormat | null): BRegPreparedCreate
  recoverCreate(binding: BRegCreateBinding, prepared: BRegPreparedCreate): BRegRecoveredCreate
  executeRecoveredCreate(binding: BRegCreateBinding, recovered: BRegRecoveredCreate): Promise<CompleteOutcome<RecordEnvelope>>
  executeRecoveredCreateJson(binding: BRegCreateBinding, recovered: BRegRecoveredCreate): Promise<JsonOutcome>
  patchRecord(binding: BRegPatchBinding, recordId: string, etag: string, operations: ReadonlyArray<PatchOperation | RemovePatchOperation>, idempotencyKey: string, format?: RecordFormat | null): Promise<CompleteOutcome<RecordEnvelope>>
  batchRecords(binding: BRegBatchBinding, request: BRegBatchInput, idempotencyKey: string, accessReason?: string | null): Promise<CompleteOutcome<BRegBatchReceipt>>
  batchRecordsJson(binding: BRegBatchBinding, requestJson: string, idempotencyKey: string, accessReason?: string | null): Promise<JsonOutcome>
  createIngestionRun(recordRoute: string, request: BRegIngestionRunInput, accessReason?: string | null): Promise<CompleteOutcome<BRegIngestionRun>>
  listIngestionRuns(recordRoute: string, query?: BRegIngestionRunListInput | null, accessReason?: string | null): Promise<CompleteOutcome<BRegIngestionRunPage>>
  readIngestionRun(recordRoute: string, runId: string, accessProfile?: string | null, accessReason?: string | null): Promise<CompleteOutcome<BRegIngestionRun>>
  submitIngestionChunk(recordRoute: string, runId: string, chunk: BRegIngestionChunk, profileId: string, accessReason?: string | null): Promise<CompleteOutcome<BRegIngestionChunkSubmission>>
  cancelIngestionRun(recordRoute: string, runId: string, accessProfile?: string | null, accessReason?: string | null): Promise<CompleteOutcome<BRegIngestionRun>>
  ingestionChunkReceipt(recordRoute: string, runId: string, chunkIndex: SafeInteger, profileId: string, accessReason?: string | null): Promise<CompleteOutcome<BRegIngestionChunkReceipt>>
  tombstoneRecord(binding: BRegTombstoneBinding, recordId: string, etag: string, idempotencyKey: string, format?: RecordFormat | null): Promise<CompleteOutcome<RecordEnvelope>>
  tombstoneRecordJson(binding: BRegTombstoneBinding, recordId: string, etag: string, idempotencyKey: string, format?: RecordFormat | null): Promise<JsonOutcome>
  getRecordsJson(recordRoute: string, recordIds: ReadonlyArray<string>, accessProfile?: string | null, accessReason?: string | null, request?: ReadRequestOptions): Promise<JsonOutcome>
  getRecordJson(recordRoute: string, recordId: string, options?: RecordOptions | null, request?: ReadRequestOptions): Promise<JsonOutcome>
  listRecordsJson(recordRoute: string, options?: ListOptions | null, request?: ReadRequestOptions): Promise<JsonOutcome>
  continueListJson(continuation: ListContinuation, request?: ReadRequestOptions): Promise<JsonOutcome>
  getGeoJsonRecordJson(recordRoute: string, recordId: string, options?: GeoJsonOptions | null): Promise<JsonOutcome>
  listGeoJsonRecordsJson(recordRoute: string, options?: GeoJsonListOptions | null): Promise<JsonOutcome<GeoJsonListContinuation>>
  continueGeoJsonListJson(continuation: GeoJsonListContinuation): Promise<JsonOutcome<GeoJsonListContinuation>>
  listCurrentRecordsJson(recordRoute: string, options?: CollectionOptions | null): Promise<JsonOutcome<CurrentListContinuation>>
  continueCurrentListJson(continuation: CurrentListContinuation): Promise<JsonOutcome<CurrentListContinuation>>
  listRecordsAsOfJson(recordRoute: string, options: AsOfListOptions): Promise<JsonOutcome<AsOfListContinuation>>
  continueAsOfListJson(continuation: AsOfListContinuation): Promise<JsonOutcome<AsOfListContinuation>>
  listSnapshotRecordsJson(recordRoute: string, options?: SnapshotListOptions | null): Promise<JsonOutcome<SnapshotListContinuation>>
  continueSnapshotListJson(continuation: SnapshotListContinuation): Promise<JsonOutcome<SnapshotListContinuation>>
  listRelationshipRecordsJson(recordRoute: string, recordId: string, pathRoute: string, options?: CollectionOptions | null): Promise<JsonOutcome<RelationshipListContinuation>>
  continueRelationshipListJson(continuation: RelationshipListContinuation): Promise<JsonOutcome<RelationshipListContinuation>>
  lookupRecordJson(recordRoute: string, selector: string, valuesJson?: string | null, options?: RecordProjectionOptions | null, request?: ReadRequestOptions): Promise<JsonOutcome>
  createRecordJson(binding: BRegCreateBinding, dataJson: string, idempotencyKey: string, format?: RecordFormat | null): Promise<JsonOutcome>
  patchRecordJson(binding: BRegPatchBinding, recordId: string, etag: string, operationsJson: string, idempotencyKey: string, format?: RecordFormat | null): Promise<JsonOutcome>
}

export type BRegProposalTransition = 'edit' | 'submit' | 'revise' | 'rebase' | 'retry' | 'cancel' | 'apply'
export type BRegAvailabilityReason = 'pending-review' | 'review-rejected' | 'review-changes-requested' | 'review-ended' | 'stale-revision' | 'package-changed' | 'target-outside-party' | 'transfer-refused' | 'dependency-outage' | 'invalid-input' | 'already-applied' | 'limit-reached' | 'application-pending' | 'attachment-required' | 'attachment-not-allowed' | 'attachment-document-type' | 'attachment-pending' | 'ask-answered' | 'ask-closed' | 'ask-due-passed'
export type BRegRecoveryHint = 'refresh' | 'revise' | 'retry' | 'rebase' | 'cancel' | 'correct-input' | 'receipt-only'
export type BRegAvailability =
  | { readonly available: true; readonly observedRevision: number }
  | { readonly available: false; readonly observedRevision: number; readonly reason: BRegAvailabilityReason; readonly recovery: BRegRecoveryHint }
export interface BRegProposalLink { readonly method: 'GET' | 'POST'; readonly path: string; readonly accessProfile: string; readonly operation: string; readonly ifMatch?: string; readonly availability?: BRegAvailability }
export interface BRegProposalAttachment {
  readonly label?: string; readonly description?: string; readonly documentTypes?: ReadonlyArray<BRegAttachmentDocumentType>
  readonly id: string; readonly required: boolean; readonly maximumBytes: number
  readonly contentTypes: ReadonlyArray<string>; readonly classification: 'public' | 'internal' | 'restricted'
  readonly links: Readonly<Partial<Record<'download' | 'upload' | 'remove', Omit<BRegProposalLink, 'method'> & {readonly method: 'GET' | 'PATCH' | 'DELETE'}>>>
  readonly value?: {readonly submissionVersion: number; readonly sha256: string; readonly contentType: string; readonly documentType?: string; readonly byteSize: number; readonly uploadedAt?: string; readonly verificationStatus: 'notRequired' | 'pending' | 'approved' | 'rejected'}
}
export interface BRegProposalAddition {
  readonly id: string; readonly submissionVersion: number; readonly sha256: string; readonly byteSize: number
  readonly contentType: string; readonly addedAt: string; readonly verificationStatus: 'notRequired' | 'pending' | 'approved' | 'rejected'
  readonly links: Readonly<Partial<Record<'download', BRegProposalLink>>>
}
export interface BRegProposalAdditionSlot {
  readonly id: string; readonly maximumBytes: number; readonly maximumCount: number
  readonly contentTypes: ReadonlyArray<string>; readonly classification: 'public' | 'internal' | 'restricted'
  readonly items: ReadonlyArray<BRegProposalAddition>; readonly links: Readonly<Partial<Record<'add', BRegProposalLink>>>
}
export interface BRegProposalApplication {
  readonly applicationId: string; readonly submissionVersion: number; readonly effectDigest: string
  readonly appliedBy?: string; readonly appliedAt?: string
  readonly resultLinks: ReadonlyArray<{readonly recordType: string; readonly recordId: string; readonly revision: number}>
}
export interface BRegProposalApplicationStatus {
  readonly state: 'awaiting-review' | 'pending' | 'applying' | 'blocked' | 'applied' | 'cancelled' | 'rejected'
  readonly mode: 'automatic' | 'manual'
  readonly reason?: 'package-changed' | 'dependency-outage' | 'evidence-not-accepted' | 'lease-expired' | 'application-refused' | 'target-outside-party' | 'transfer-refused' | 'attempts-exhausted' | 'identifier-exhausted'
  readonly recovery?: 'retry' | 'rebase' | 'revise' | 'cancel' | 'correct-input'
  readonly automaticRetry?: {readonly scheduled: boolean; readonly attempts: number; readonly maximumAttempts: number}
}
export interface BRegProposalMessage {
  readonly id: string; readonly from: 'party' | 'official'; readonly partyRole?: 'owner' | 'subject';
  readonly mine: boolean; readonly sentAt: string; readonly text?: string;
}
export interface BRegProposalMessages {
  readonly count: number; readonly unread: number; readonly lastSentAt?: string;
  /** Present on review-context batch summaries that identify the read position. */
  readonly readerSide?: 'party' | 'official';
  readonly items?: ReadonlyArray<BRegProposalMessage>;
  readonly links?: Readonly<Partial<Record<'message' | 'markRead' | 'list', BRegProposalLink>>>;
}
export interface BRegProposalMessagePage {
  readonly items: ReadonlyArray<BRegProposalMessage>; readonly nextCursor?: string;
  readonly links: Readonly<Partial<Record<'message' | 'markRead' | 'list', BRegProposalLink>>>;
}
export interface BRegMessagePageOutcome {
  readonly kind: 'complete'; readonly value: BRegProposalMessagePage; readonly traceId: string;
}
export type BRegReviewMessageValue = BRegProposalDocument | BRegProposalReviewDocument | BRegProposalMessages
export interface BRegReviewMessageOutcome {
  readonly kind: 'complete'; readonly value: BRegReviewMessageValue;
  readonly traceId: string; readonly etag?: string;
}
export interface BRegReviewMarkReadOutcome {
  readonly kind: 'complete'; readonly value: BRegReviewMessageValue | null;
  readonly traceId: string; readonly etag?: string;
}
export interface BRegProposalReviewDocument {
  readonly id: string; readonly actionId: string; readonly actionRevision: string
  readonly submissionVersion: number; readonly revision: number; readonly effectDigest: string; readonly reviewable: boolean
  readonly subject: {readonly source: string; readonly subjectType: 'proposal'; readonly id: string; readonly version: string; readonly digest: string}
  readonly context: {readonly reference: string; readonly contract?: {readonly id: string; readonly revision: string; readonly schemaDigest: string}; readonly fields?: Readonly<Record<string, JsonValue>>; readonly additionalForms?: Readonly<Record<string, string>>; readonly messages?: BRegProposalMessages; readonly asks?: ReadonlyArray<BRegProposalReviewAsk>}
  readonly requestId?: string
  /** Present only on an explicit progress status read while the accepted request remains pending. */
  readonly progressCode?: string
  /** Status reads only: where the submission stands with the Review provider. `reason` is present exactly when `state` is `failed`. */
  readonly handoff?: {readonly state: 'pending' | 'accepted' | 'failed' | 'withdrawn'; readonly reason?: 'remote-refused' | 'producer-identity-mismatch' | 'review-acceptance-changed' | 'review-policy-changed' | 'submission-recovery-expired' | 'operator-closed' | 'unspecified'}
  readonly authority?: string
  readonly policy?: {readonly id: string} & (
    | {readonly version?: never; readonly digest?: never}
    | {readonly version: string; readonly digest: string}
  )
  readonly result?: {readonly state: 'pending' | 'approved' | 'rejected' | 'changes-requested' | 'answered' | 'cancelled' | 'superseded' | 'expired'; readonly resultId?: string; readonly completedAt?: string; readonly availableUntil?: string}
}
/** Who is expected to act next, derived by BReg. */
export type BRegProposalTurn = 'party' | 'official' | 'nobody'
/** Which party of a Proposal a party-bound entry admitted the caller as. */
export type BRegProposalPartyRole = 'owner' | 'subject'
export type BRegProposalStatus = 'draft' | 'awaiting-party' | 'in-review' | 'approved' | 'processing' | 'applied' | 'rejected' | 'cancelled'
/** The review decision on one submission. The public reason is the only reviewer text BReg serves. */
export interface BRegProposalDecision { readonly status: 'approved' | 'rejected' | 'changes-requested' | 'answered'; readonly decidedAt: string; readonly publicReason?: string }
/** Why the review authority refused to take a submission. BReg names only these codes and never the authority's own text. */
export interface BRegProposalHandoffRefusal { readonly code: 'review.initiator-required' | 'review.initiator-excluded' | 'review.policy-mismatch' | 'review.refused' }
/** One submit guard result frozen with the exact Proposal submission. */
export interface BRegProposalSubmitGuard {
  readonly id: string
  /** `identity` in this release. Future guard kinds remain visible as served. */
  readonly kind: string
  /** `attested` in this release. Future bases remain visible as served. */
  readonly basis: string
  readonly label: string
  readonly sourceLabel: string
}
export interface BRegProposalSubmission {
  readonly id: string; readonly actionId: string; readonly actingFor?: string; readonly submissionVersion: number; readonly current: boolean; readonly effectDigest: string
  readonly review: NonNullable<BRegProposalReviewDocument['result']> | null
  readonly application: (Omit<BRegProposalApplicationStatus, 'mode'> & {readonly mode?: BRegProposalApplicationStatus['mode']; readonly applicationId?: string; readonly appliedBy?: string; readonly appliedAt?: string}) | null
  readonly decision?: BRegProposalDecision
  readonly handoffRefusal?: BRegProposalHandoffRefusal
  readonly submitGuards?: ReadonlyArray<BRegProposalSubmitGuard>
}
export interface BRegProposalTarget {
  readonly input: string
  readonly recordType: string
  readonly id: string
  readonly title?: string
}
export interface BRegProposalDocument { readonly id: string; readonly actionId: string; readonly actionRevision: string; readonly submittedActionRevision?: string; readonly submissionVersion: number; readonly revision: number; readonly state: 'draft' | 'submitted' | 'cancelled' | 'applied' | 'rejected'; readonly createdAt?: string; readonly firstSubmittedAt?: string; readonly partyRole?: BRegProposalPartyRole; readonly actingFor?: string; readonly turn?: BRegProposalTurn; readonly status?: BRegProposalStatus; readonly decision?: BRegProposalDecision; readonly handoffRefusal?: BRegProposalHandoffRefusal; readonly title?: string; readonly input?: JsonObject; readonly targets?: ReadonlyArray<BRegProposalTarget>; readonly blockedReason?: string; readonly effectDigest?: string; readonly application?: BRegProposalApplication; readonly applicationStatus?: BRegProposalApplicationStatus; readonly links: Readonly<Partial<Record<BRegProposalTransition | 'self' | 'reviewContext' | 'reviewStatus', BRegProposalLink>>>; readonly attachments?: Readonly<Record<string, BRegProposalAttachment>>; readonly additions?: Readonly<Record<string, BRegProposalAdditionSlot>>; readonly additionalForms?: Readonly<Record<string, BRegProposalForm>>; readonly formEntryId?: string; readonly messages?: BRegProposalMessages; readonly asks?: ReadonlyArray<BRegProposalAsk> }
export declare class BRegProposal { private constructor(); private readonly __opaque: void; readonly responseEtag: string | null; readonly identifier: string; readonly actionIdentifier: string; readonly documentJson: string; readonly inputJson?: string | null }
export declare class BRegProposalGetBinding { private constructor(); private readonly __opaque: void }
export declare class BRegProposalReviewBinding { private constructor(); private readonly __opaque: void }

/** Inert document value projected by an authored Review context field. */
export interface BRegProposalReviewAttachment {
  readonly type: 'document'
  readonly slotId: string
  readonly sha256: string
  readonly contentType: string
  /** The document the applicant stated this file is. */
  readonly documentType?: string
  readonly byteSize: number
  readonly download: {
    readonly method: 'GET'
    readonly operation: 'get-review-context'
    readonly accessProfile: string
    readonly path: string
  }
}
export declare class BRegProposalCollection { private constructor(); private readonly __opaque: void }
export type BatchGetItem =
  | { readonly id: string; readonly record: RecordEnvelope }
  | { readonly id: string; readonly problem: { readonly code: 'resource.not-found' } }

export interface BRegProposalPage { readonly items: ReadonlyArray<BRegProposal>; readonly nextCursor?: string; readonly notFound?: ReadonlyArray<string> }
export declare class BRegPreparedProposal { private constructor(); private readonly __opaque: void; static fromBytes(bytes: Buffer): BRegPreparedProposal; toBytes(): Buffer }


export type BRegProposalAskState = 'open' | 'answered' | 'expired' | 'closed'
export type BRegProposalAskWant = {readonly kind: 'answer'} | {readonly kind: 'document'} | {readonly kind: 'form'; readonly form: string}
export interface BRegReviewFormEntry { readonly id: string; readonly addedAt: string; readonly input?: JsonObject; readonly contractChanged?: boolean }
export interface BRegProposalFormEntry extends BRegReviewFormEntry { readonly submissionVersion: number }
export interface BRegProposalForm {
  readonly id: string; readonly maximumCount: number; readonly items?: ReadonlyArray<BRegProposalFormEntry>;
  readonly links?: Readonly<Partial<Record<'add', BRegProposalLink>>>;
}
export interface BRegProposalAnswerRequest {readonly text?: string; readonly additions?: ReadonlyArray<string>; readonly formEntries?: ReadonlyArray<string>}
export interface BRegProposalAskAnswer {readonly text?: string; readonly additions: ReadonlyArray<string>; readonly formEntries?: ReadonlyArray<string>; readonly answeredAt: string}
export interface BRegProposalAsk {
  readonly id: string; readonly text: string; readonly wants: ReadonlyArray<BRegProposalAskWant>
  readonly askedAt: string; readonly dueAt?: string; readonly state: BRegProposalAskState
  readonly answer?: BRegProposalAskAnswer; readonly links: Readonly<Partial<Record<'answer', BRegProposalLink>>>
}
export interface BRegProposalReviewAnswerDownload {readonly method: 'GET'; readonly operation: 'get-review-context'; readonly accessProfile: string; readonly path: string}
export interface BRegProposalReviewAnswerDocument {
  readonly id: string; readonly sha256: string; readonly contentType: string; readonly byteSize: number
  readonly verificationStatus: 'notRequired' | 'pending' | 'approved' | 'rejected'; readonly download?: BRegProposalReviewAnswerDownload
}
export interface BRegProposalReviewAnswer {readonly text?: string; readonly documents: ReadonlyArray<BRegProposalReviewAnswerDocument>; readonly formEntries?: ReadonlyArray<BRegReviewFormEntry>; readonly answeredAt: string}
export interface BRegProposalReviewAsk extends Omit<BRegProposalAsk, 'answer' | 'links'> {readonly answer?: BRegProposalReviewAnswer}

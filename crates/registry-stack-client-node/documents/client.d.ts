import type { Buffer } from 'node:buffer'

/** An integer for which Number.isSafeInteger is true. */
export type SafeInteger = number
export type Instant = string

export interface DocumentsClientConfig {
  baseUrl: string
  /** Defaults to true. Set false only to accept a development deployment. */
  refuseDevelopmentPeer?: boolean
  attemptTimeoutMilliseconds?: SafeInteger
  connectTimeoutMilliseconds?: SafeInteger
  /** JSON responses default to 4 MiB, with a maximum of 16 MiB. */
  maximumResponseBytes?: SafeInteger
  /** Downloads default to 16 MiB, with a maximum of 64 MiB. */
  maximumDownloadBytes?: SafeInteger
  /** Set both transfer allowances together. They extend the attempt timeout. */
  transferMinimumMilliseconds?: SafeInteger
  transferPerMebibyteMilliseconds?: SafeInteger
  userAgent?: string
  /** PEM CA bundle. Replaces the platform trust roots and requires HTTPS. */
  trustedRootCertificates?: string
}

export interface DocumentsOutcome<T> { kind: 'complete'; value: T; traceId: string }
export interface PageRequest { cursor?: string; limit?: SafeInteger }
interface Page<T> { items: ReadonlyArray<T>; nextCursor?: string }
export type DocumentPage = Page<DocumentView>
export type DocumentGrantPage = Page<DocumentGrantView>
export type VerificationJobPage = Page<VerificationJobView>
export type ErasureJobPage = Page<ErasureJobView>
export type HookDeliveryPage = Page<HookDeliveryView>

export interface DocumentPolicyList { items: ReadonlyArray<DocumentPolicyView> }
export interface DocumentPolicyView {
  id: string
  version: string
  label: string
  maximumDocumentBytes: SafeInteger
  allowedContentTypes: ReadonlyArray<string>
  grantExpiryHours: SafeInteger
  maximumGrantExpiryHours: SafeInteger
}

export interface CustodianRef { signInIssuer?: string; subject: string }
export interface PolicyBinding { id: string; version: string; digest: string }
export interface ReserveDocumentRequest {
  policyId: string
  custodian?: CustodianRef
  expectedDigest: string
  length: SafeInteger
  mediaType: string
  issuingInstitution?: string
  label?: string
  party?: string
}
export interface ReservationView {
  document: DocumentView
  uploadPath: string
  uploadExpiresAt: Instant
}
export type DocumentAction = 'download' | 'share' | 'revoke-share' | 'list-shares' | 'request-erasure'
export type DocumentStatus = 'awaiting-content' | 'pending' | 'ready' | 'suspended' | 'rejected' | 'erasure-pending' | 'erased'
export interface DocumentView {
  id: string
  policy: PolicyBinding
  custodian: CustodianRef
  version: DocumentVersionView
  label?: string
  party?: string
  actions: ReadonlyArray<DocumentAction>
}
export interface DocumentVersionView {
  id: string
  status: DocumentStatus
  mediaType: string
  expectedDigest: string
  length: SafeInteger
  reservedAt: Instant
  finalizedAt?: Instant
}
export interface DocumentContent { mediaType: string; bytes: Buffer }

export type ActorKind = 'service' | 'human'
/** `issuer` is one the Document Store accepts access tokens from. Without it, a request names the issuer of the caller. An answer gives it. */
export interface GranteeRef { issuer?: string; signInIssuer?: string; subject: string; kind: ActorKind }
export interface IssueGrantRequest { versionId: string; grantee: GranteeRef; expiryHours?: SafeInteger }
export type GrantState = 'active' | 'expired' | 'revoked'
export interface DocumentGrantView {
  id: string
  documentId: string
  versionId: string
  grantee: GranteeRef
  state: GrantState
  issuedAt: Instant
  expiresAt: Instant
  revokedAt?: Instant
}

export type WorkState = 'pending' | 'leased' | 'delivered' | 'dead-lettered' | 'expired' | 'unknown' | 'cancelled'
export type JobFailureClass = 'attempts-exhausted' | 'failed-permanently'
interface WorkItem {
  policyId: string
  state: WorkState
  generation: SafeInteger
  attempt: SafeInteger
  updatedAt: Instant
  nextAttemptAt?: Instant
  deadLetteredAt?: Instant
}
export interface VerificationJobView extends WorkItem {
  versionId: string
  documentId: string
  failureClass?: JobFailureClass
}
export interface ErasureJobView extends VerificationJobView { dueAt?: Instant }
export interface HookDeliveryView extends WorkItem {
  eventId: string
  deliveryId: string
  hookId: string
  trigger: string
  destinationId: string
  createdAt: Instant
  failureClass?: string
}
export type OperatorReasonCode =
  | 'dependency-restored' | 'receiver-recovered' | 'configuration-corrected'
  | 'destination-retired' | 'reupload-required' | 'incident' | 'other'
export type OperatorActionRequest = { expectedGeneration: SafeInteger } & (
  | { reasonCode: 'incident' | 'other'; operatorReference: string }
  | { reasonCode: Exclude<OperatorReasonCode, 'incident' | 'other'>; operatorReference?: string }
)

export type DocumentsProblemCode =
  | 'acting-for.unsupported'
  | 'authentication.refused'
  | 'call-context.invalid'
  | 'call-context.required'
  | 'custody.not-permitted'
  | 'custody.quota-exceeded'
  | 'document-grant.expiry-out-of-range'
  | 'document-grant.issuer-unknown'
  | 'document-policy.unknown'
  | 'document-version.not-releasable'
  | 'document.content-type-not-allowed'
  | 'document.too-large'
  | 'idempotency.closing-limit-exceeded'
  | 'idempotency.expired'
  | 'idempotency.key-invalid'
  | 'idempotency.key-reused'
  | 'mandate.refused'
  | 'mandate.unavailable'
  | 'operator.erasure-discard-refused'
  | 'operator.generation-mismatch'
  | 'operator.not-dead-lettered'
  | 'operator.not-recoverable'
  | 'profile.not-authorized'
  | 'request.body-too-large'
  | 'request.invalid'
  | 'request.method-not-allowed'
  | 'request.not-found'
  | 'request.unprocessable'
  | 'request.unsupported-media-type'
  | 'resource.not-found'
  | 'service.unavailable'
  | 'upload.content-type-mismatch'
  | 'upload.digest-mismatch'
  | 'upload.expired'
  | 'upload.finalized'
  | 'upload.length-mismatch'
export type DocumentsProtocolFailure =
  | 'header-bounds' | 'trace-context' | 'media-type' | 'body' | 'content-digest' | 'problem' | 'status' | 'protocol'
export class DocumentsClientError extends Error {
  readonly kind: 'configuration' | 'invalid-request' | 'transport' | 'problem' | 'protocol' | 'development-peer'
  /** The operation may have taken effect. Reuse the exact request and key to recover a keyed operation. */
  readonly outcomeUnknown: boolean
  readonly code?: DocumentsProblemCode
  readonly title?: string
  /** A fixed product explanation or a value-free reason for a local refusal, when available. */
  readonly detail?: string
  readonly status?: SafeInteger
  readonly traceId?: string
  /** Only on a generation mismatch when the generation fits a safe integer. */
  readonly currentGeneration?: SafeInteger
  readonly transportKind?: 'connect' | 'timeout' | 'exchange' | 'response-too-large'
  readonly protocolFailure?: DocumentsProtocolFailure
}

export class DocumentsClient {
  constructor(config: DocumentsClientConfig)
  health(): Promise<DocumentsOutcome<null>>
  ready(): Promise<DocumentsOutcome<null>>
  policies(token: string): Promise<DocumentsOutcome<DocumentPolicyList>>
  reserveDocument(token: string, idempotencyKey: string, request: ReserveDocumentRequest): Promise<DocumentsOutcome<ReservationView>>
  listDocuments(token: string, page?: PageRequest): Promise<DocumentsOutcome<DocumentPage>>
  document(token: string, documentId: string): Promise<DocumentsOutcome<DocumentView>>
  uploadContent(token: string, reservation: ReservationView, bytes: Uint8Array): Promise<DocumentsOutcome<DocumentView>>
  /** No bytes are returned until the exact version matches the expected SHA-256 digest. */
  downloadContent(token: string, documentId: string, versionId: string, expectedDigest: string): Promise<DocumentsOutcome<DocumentContent>>
  issueGrant(token: string, idempotencyKey: string, documentId: string, request: IssueGrantRequest): Promise<DocumentsOutcome<DocumentGrantView>>
  documentGrants(token: string, documentId: string, page?: PageRequest): Promise<DocumentsOutcome<DocumentGrantPage>>
  receivedGrants(token: string, page?: PageRequest): Promise<DocumentsOutcome<DocumentGrantPage>>
  revokeGrant(token: string, grantId: string): Promise<DocumentsOutcome<DocumentGrantView>>
  requestErasure(token: string, documentId: string): Promise<DocumentsOutcome<DocumentView>>
  verificationJobs(token: string, state?: WorkState | null, page?: PageRequest): Promise<DocumentsOutcome<VerificationJobPage>>
  verificationJob(token: string, versionId: string): Promise<DocumentsOutcome<VerificationJobView>>
  replayVerificationJob(token: string, idempotencyKey: string, versionId: string, request: OperatorActionRequest): Promise<DocumentsOutcome<VerificationJobView>>
  discardVerificationJob(token: string, idempotencyKey: string, versionId: string, request: OperatorActionRequest): Promise<DocumentsOutcome<VerificationJobView>>
  erasureJobs(token: string, state?: WorkState | null, page?: PageRequest): Promise<DocumentsOutcome<ErasureJobPage>>
  erasureJob(token: string, versionId: string): Promise<DocumentsOutcome<ErasureJobView>>
  replayErasureJob(token: string, idempotencyKey: string, versionId: string, request: OperatorActionRequest): Promise<DocumentsOutcome<ErasureJobView>>
  /** The service refuses to discard erasure jobs. */
  discardErasureJob(token: string, idempotencyKey: string, versionId: string, request: OperatorActionRequest): Promise<DocumentsOutcome<ErasureJobView>>
  hookDeliveries(token: string, state?: WorkState | null, page?: PageRequest): Promise<DocumentsOutcome<HookDeliveryPage>>
  hookDelivery(token: string, eventId: string, deliveryId: string): Promise<DocumentsOutcome<HookDeliveryView>>
  replayHookDelivery(token: string, idempotencyKey: string, eventId: string, deliveryId: string, request: OperatorActionRequest): Promise<DocumentsOutcome<HookDeliveryView>>
  discardHookDelivery(token: string, idempotencyKey: string, eventId: string, deliveryId: string, request: OperatorActionRequest): Promise<DocumentsOutcome<HookDeliveryView>>
}

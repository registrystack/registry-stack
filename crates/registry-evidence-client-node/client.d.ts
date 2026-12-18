// The package's actual entry point. `index.d.ts` is napi-rs output that
// `package.json`'s `build` script rewrites and `check:types` diffs
// byte-for-byte against a fresh generation; the hand-written surface below is
// checked separately, by `__test__/drift.test.js`, against the real module.
// Keep this list explicit: generated loader diagnostics are not exported by
// client.js.
export {
  AudienceScopedResult,
  PreparedEvidenceRequest,
  PreparedEvidenceRequestBatch,
  RawEvidenceRequestBatchResponse,
  RawEvidenceResponse,
  SdJwtVcBatchResponse,
  verifyRetained,
  verifyRetainedAsOf,
} from './index'
export type {
  SubjectContinuity,
  VerifiedEvidence,
  VerifiedEvidenceRequestBatch,
  VerifiedEvidenceRequestBatchItem,
} from './index'

import {
  EvidenceClient as NativeEvidenceClient,
  PreparedEvidenceRequest,
  PreparedEvidenceRequestBatch,
} from './index'

/** The signed response encoding closed before one request is sent. */
export type EvidenceResponseFormat = 'signed-jws' | 'sd-jwt-vc'

/**
 * How an assertion's facts were obtained. `source` means Evidence acquired
 * them itself from an authoritative source; `holder-presented` means a holder
 * presented another issuer's credential and Evidence verified it. A request
 * accepts `source` only unless it names more in `acceptedChannels`.
 */
export type EvidenceChannel = 'source' | 'holder-presented'

/**
 * The channel policy a request or request batch may state. Both members are
 * optional: absent `acceptedChannels` means `['source']` only, so a request
 * that never names a channel refuses an assertion a holder presented, and
 * absent `maximumCredentialAgeSeconds` means no credential age bound, which
 * applies to `holder-presented` assertions only.
 */
export interface EvidenceChannelPolicy {
  acceptedChannels?: ReadonlyArray<EvidenceChannel>
  maximumCredentialAgeSeconds?: number
}

/**
 * What a `holder-presented` assertion states about the credential the holder
 * presented: the `presentedCredential` member of a verified `evidence`, present
 * if and only if its `channel` is `holder-presented`.
 */
export interface PresentedCredential {
  readonly trustEntry: string
  readonly issuer: string
  readonly type: string
  readonly issuedAt: string
  readonly subjectLink: 'possession' | 'attribute-match'
}

/** An opaque, versioned subject-continuity receipt owned by the application. */
export interface SubjectBindingReceipt {
  readonly schema: 'registry.evidence-subject-binding-receipt/v1'
  readonly [field: string]: unknown
}

/**
 * The hand-written progressive result view refines napi-rs's JSON-shaped
 * generated declarations without pretending it can infer a domain-specific
 * output type. Its discriminants mirror the native result exactly.
 */
export type ProgressiveSubjectContinuity =
  | { readonly status: 'firstUse'; readonly receipt: SubjectBindingReceipt }
  | { readonly status: 'matched'; readonly receipt: SubjectBindingReceipt }

export interface ProgressiveVerifiedResult {
  readonly evidence: unknown
  /** The exchange's trace identifier, `null` when the response carried none. */
  readonly traceId: string | null
  readonly values: Readonly<Record<string, unknown>>
  readonly value: unknown
  readonly subjectContinuity: ProgressiveSubjectContinuity
  /** Pre-response trust and policy snapshot. Retain with the exact artifact. */
  readonly retainedVerification: Buffer
}

/** A signed-JWS result. The credential member of the native result is `null`. */
export interface ProgressiveVerifiedAssertion extends ProgressiveVerifiedResult {
  readonly assertion: Buffer
  readonly credential: null
  /** A signed JWS assertion carries no status reference. */
  readonly credentialStatus: null
}

/** An SD-JWT VC result. The assertion member of the native result is `null`. */
export interface ProgressiveVerifiedAudienceScopedCredential extends ProgressiveVerifiedResult {
  readonly assertion: null
  readonly credential: string
  /**
   * `valid`, or `unavailable` when the client accepts an unavailable status;
   * `null` for a credential without a status reference.
   */
  readonly credentialStatus: 'valid' | 'suspended' | 'revoked' | 'unavailable' | null
}

export type ProgressiveResult =
  | ({ readonly responseFormat: 'signed-jws' } & ProgressiveVerifiedAssertion)
  | ({ readonly responseFormat: 'sd-jwt-vc' } & ProgressiveVerifiedAudienceScopedCredential)

export type AudienceScopedRequest = {
  handle: string
  responseFormat?: EvidenceResponseFormat
  /** One request-origin subject. Node keeps the selector map explicit. */
  selectors?: Readonly<Record<string, string | number | boolean>>
  /** Multiple roles, or a request whose selector field needs a reserved name. */
  subjects?: Readonly<Record<string, Readonly<Record<string, string | number | boolean>>>>
  /** A prior receipt the application chose to retain. Nothing is persisted by this package. */
  bindingReceipt?: SubjectBindingReceipt
  /** See `EvidenceChannelPolicy`. Absent means `source` only. */
  acceptedChannels?: ReadonlyArray<EvidenceChannel>
  /** See `EvidenceChannelPolicy`. Absent means no credential age bound. */
  maximumCredentialAgeSeconds?: number
}

/**
 * The pinned verification key set, as a JWKS document. It is a trust input:
 * the client never fetches one to verify a response it already holds.
 */
export interface TrustedJwks {
  keys: ReadonlyArray<Readonly<Record<string, unknown>>>
  readonly [field: string]: unknown
}

/**
 * A private-key-JWT client-credentials exchange the client performs for
 * itself. `clientKey` holds the private half; it stays in this process and
 * reaches nothing but the token endpoint.
 */
export interface PrivateKeyJwtConfig {
  tokenEndpoint: string
  clientId: string
  clientKey: Readonly<Record<string, unknown>>
  /**
   * The audience of the client assertion: the authorization server's issuer
   * identifier, exactly as its metadata publishes it (RFC 10070 section 4).
   * Required; there is no default. This is not the `resource` of the token
   * request.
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
  assertionLifetimeSeconds?: number
  refreshMarginSeconds?: number
  attemptTimeoutMilliseconds?: number
  connectTimeoutMilliseconds?: number
  userAgent?: string
  /** Additional trust roots for the token endpoint, as a PEM bundle. */
  trustedRootCertificates?: string
}

/**
 * Exactly one credential source. A configuration naming both is refused, so a
 * merge of two authentication settings cannot silently pick one.
 */
export type EvidenceTokenConfig =
  | { static: string }
  | { privateKeyJwt: PrivateKeyJwtConfig }

/** A verified actor/grant generation with a bounded authorization lifetime. */
export interface EvidenceExchangeContext {
  issuer: string
  subject: string
  audience: string
  generation: string
  deadlineSeconds: number
  grantId?: string
}

/**
 * The client half of an exchange authorization.
 *
 * This is not a `PrivateKeyJwtConfig`, even though the two describe the same
 * kind of client: an exchange is pinned to one resource and scope set, so both
 * are required here, and the object is read by the shared exchange
 * configuration parser rather than by the binding's own reader. Node exposes
 * both timeout controls in milliseconds.
 */
export interface EvidenceExchangeClientConfig {
  tokenEndpoint: string
  clientId: string
  /** The client's private key, as a JWK. */
  clientKey: Readonly<Record<string, unknown>>
  /**
   * The audience of the client assertion: the authorization server's issuer
   * identifier, exactly as its metadata publishes it (RFC 10070 section 4).
   * Required; there is no default.
   */
  audience: string
  /**
   * The RFC 8707 resource indicator the token is requested for: the resource
   * server's registered identifier, not a URL to fetch.
   */
  resource: string
  /**
   * The scopes requested for the token, sent as one space-delimited `scope`
   * parameter. A requested scope may narrow the client's registered
   * permission set; it can never widen it.
   */
  scopes: ReadonlyArray<string>
  assertionLifetimeSeconds?: number
  refreshMarginSeconds?: number
  attemptTimeoutMilliseconds?: number
  connectTimeoutMilliseconds?: number
  userAgent?: string
  /** Additional trust roots for the token endpoint, as a PEM bundle. */
  trustedRootCertificates?: string
}

/** The owning authority a remote-sourced exchange obtains assertions from. */
export interface EvidenceExchangeRemoteSourceConfig {
  endpoint: string
  bootstrap: EvidenceExchangeClientConfig
  bootstrapResource: string
  bootstrapScope: string
  attemptTimeoutMilliseconds?: number
  connectTimeoutMilliseconds?: number
  userAgent?: string
  /** Additional trust roots for the authority, as a PEM bundle. */
  trustedRootCertificates?: string
}

/**
 * Context-bound RFC 8693 exchange authorization. A `firstParty` source uses a
 * host-verified person context with no `grantId`; a `remote` authority source
 * requires a `grantId` on its context.
 */
export type EvidenceExchangeAuthorizationConfig = {
  client: EvidenceExchangeClientConfig
} & (
  | {
      context: Omit<EvidenceExchangeContext, 'grantId'> & { grantId?: never }
      firstParty: { key: Readonly<Record<string, unknown>>, attributes: Readonly<Record<string, unknown>> }
      remote?: never
    }
  | {
      context: Omit<EvidenceExchangeContext, 'grantId'> & { grantId: string }
      firstParty?: never
      remote: EvidenceExchangeRemoteSourceConfig
    }
)

/**
 * The configuration `new EvidenceClient(...)` reads. Configure exactly one of
 * `token` or `authorization`.
 */
export type EvidenceClientConfig = {
  baseUrl: string
  refuseDevelopmentPeer?: boolean
  trustedJwks: TrustedJwks
  revokedKeyIds: ReadonlyArray<string>
  attemptTimeoutMilliseconds?: number
  connectTimeoutMilliseconds?: number
  userAgent?: string
  /** Additional trust roots for the deployment, as a PEM bundle. */
  trustedRootCertificates?: string
  maximumResponseBytes?: number
  maxMetadataBytes?: number
  /**
   * What a credential whose status list could not be obtained does: `refuse`
   * (the default) or `accept`, which reports its status as `unavailable`,
   * never `valid`. Suspended and revoked always refuse.
   */
  statusWhenUnavailable?: 'refuse' | 'accept'
  /** Bound on the status list `requestAndVerify` reads: 1 through 4194304, default 1048576. */
  maximumStatusListBytes?: number
} & (
  | {
      token: EvidenceTokenConfig
      authorization?: never
    }
  | {
      token?: never
      authorization: { exchange: EvidenceExchangeAuthorizationConfig }
    }
)

/**
 * The client `client.js` exports, which subclasses the generated one so every
 * mapped failure normalizes to an `EvidenceClientError`. Declaring it as a
 * subclass, rather than as an interface of the same name, is what keeps the
 * generated construct signature reachable: a same-named interface would
 * shadow the re-exported class and leave `new EvidenceClient(...)` untyped.
 *
 * The members below only narrow generated declarations that cross as
 * JSON-shaped `any`; every other member is inherited unchanged.
 */
export declare class EvidenceClient extends NativeEvidenceClient {
  constructor(config: EvidenceClientConfig)
  prepare(spec: EvidenceRequestSpec): PreparedEvidenceRequest
  prepareBatch(spec: EvidenceRequestBatchSpec): PreparedEvidenceRequestBatch
  request(request: AudienceScopedRequest): Promise<ProgressiveResult>
  pendingReinstatements(cursor?: string, limit?: number): Promise<PendingReinstatementPage>
  suspendStatusEntry(idempotencyKey: string, change: StatusEntryChange): Promise<StatusChangeReport>
  revokeStatusEntry(idempotencyKey: string, change: StatusEntryChange): Promise<StatusChangeReport>
  reinstateStatusEntry(idempotencyKey: string, change: StatusEntryChange): Promise<StatusChangeReport>
  /**
   * Read an application-owned profile. `privateKeyJwk` is optional and is
   * intended for an in-memory secret-manager result; it is never retained by
   * the JavaScript wrapper.
   */
  static fromProfile(path: string, privateKeyJwk?: Readonly<Record<string, unknown>>, refuseDevelopmentPeer?: boolean): EvidenceClient
  static fromProfileWithAuthorization(
    path: string,
    authorization: { exchange: EvidenceExchangeAuthorizationConfig },
    refuseDevelopmentPeer?: boolean,
  ): EvidenceClient
}

/**
 * One credential status change for the operator routes: one entry as
 * `<list-id>/<index>`, never a selector value, the case it belongs to, and
 * the closed reason category.
 */
export interface StatusEntryChange {
  entry: string
  caseReference: string
  reason: string
}

/** What a credential status change did. A refused entry rejects instead. */
export interface StatusChangeReport {
  action: 'suspend' | 'revoke' | 'reinstate'
  matched: number
  changed: number
  unchanged: number
  refused: Readonly<Record<string, number>>
}

/** One suspended entry whose source now says valid. */
export interface PendingReinstatement {
  entry: string
  requirement: string
  sourceRevision: number
  observedAt: string
}

/** One page of pending reinstatements; `nextCursor` is absent on the last page. */
export interface PendingReinstatementPage {
  items: ReadonlyArray<PendingReinstatement>
  nextCursor?: string
}

/**
 * A holder public key a request may present, as a public JWK.
 *
 * Public material only. There is no member here for a private key half, and
 * a key carrying one (`d`, or any other private JWK member) is refused with
 * that stated as the reason: the private half stays with whoever holds it,
 * and this package never asks for it, holds it, or sends it.
 */
export interface HolderPublicKey {
  kty: 'EC'
  crv: 'P-256'
  /** The x coordinate, unpadded base64url. */
  x: string
  /** The y coordinate, unpadded base64url. */
  y: string
  alg?: 'ES256' | null
  kid?: string | null
}

/** The request-spec input accepted by `EvidenceClient.prepare`. */
export interface EvidenceRequestSpec {
  responseFormat: EvidenceResponseFormat
  requirement: string
  purpose: string
  audience: string
  evidenceType: string
  issuedBy: string
  providedBy: string
  configurationRevision: string
  expectedAssuranceProfile: unknown
  subjects: ReadonlyArray<{
    role: string
    lookup: string
    selectorValues?: Readonly<Record<string, string | number | boolean>> | null
  }>
  /**
   * Holder public keys this request presents, in the order the caller wants
   * them answered. Omit it (or pass an empty array) to present none, which is
   * the request this package has always sent.
   *
   * A request presenting several keys can be answered with one credential per
   * key, in that same order; see `SdJwtVcBatchResponse`.
   */
  holderKeys?: ReadonlyArray<HolderPublicKey>
  expectedOutputs: ReadonlyArray<Readonly<Record<string, unknown>>>
  maximumAssertionLifetimeSeconds: number
  clockSkewSeconds: number
  /** See `EvidenceChannelPolicy`. Absent means `source` only. */
  acceptedChannels?: ReadonlyArray<EvidenceChannel>
  /** See `EvidenceChannelPolicy`. Absent means no credential age bound. */
  maximumCredentialAgeSeconds?: number
  subjectExpectations:
    | 'acceptFirstUse'
    | { pinned: ReadonlyArray<{ role: string; binding: string }> }
}

/** One positional item in a multi-subject Evidence request batch. */
export interface EvidenceRequestBatchItemSpec {
  subjects: ReadonlyArray<{
    role: string
    lookup: string
    selectorValues?: Readonly<Record<string, string | number | boolean>> | null
  }>
  subjectExpectations:
    | 'acceptFirstUse'
    | { pinned: ReadonlyArray<{ role: string; binding: string }> }
}

/**
 * The common request inputs and ordered item inputs accepted by
 * `EvidenceClient.prepareBatch`.
 */
export interface EvidenceRequestBatchSpec {
  requirement: string
  purpose: string
  audience: string
  evidenceType: string
  issuedBy: string
  providedBy: string
  configurationRevision: string
  expectedAssuranceProfile: unknown
  expectedOutputs: ReadonlyArray<Readonly<Record<string, unknown>>>
  maximumAssertionLifetimeSeconds: number
  clockSkewSeconds: number
  /** See `EvidenceChannelPolicy`. Absent means `source` only. */
  acceptedChannels?: ReadonlyArray<EvidenceChannel>
  /** See `EvidenceChannelPolicy`. Absent means no credential age bound. */
  maximumCredentialAgeSeconds?: number
  items: ReadonlyArray<EvidenceRequestBatchItemSpec>
}

/**
 * The stable error envelope every mapped Evidence Node failure
 * carries, as properties on a thrown `Error` (see `src/lib.rs`'s
 * `to_napi_error` and `src/convert.rs`'s `map_client_error` for the Rust side
 * of this contract).
 *
 * `kind` is always present. The rest are present only when the underlying
 * failure carries them:
 * - `status`: `denied`, `invalid-request`, `unavailable`, `protocol`, a
 *   `not-available` status fallback, or a `token` failure with `tokenKind` of `protocol`
 * - `code`: a Problem code, a verifier failure kind, or a token refusal code
 * - `problemType`: the validated type URI for a classified Problem, including
 *   future Problems that use status fallback
 * - `traceId`: `denied`, `not-available`, `invalid-request`, `unavailable`, `protocol` (all optional)
 * - `retryAfterSeconds`: `denied`, `protocol` (both optional)
 * - `transportKind`: `transport`, and any `token` failure whose `tokenKind`
 *   is `transport`
 * - `tokenKind`: every `token` failure
 */
export declare class EvidenceClientError extends Error {
  readonly kind: string
  readonly status?: number
  readonly code?: string
  readonly problemType?: string
  readonly traceId?: string
  readonly retryAfterSeconds?: number
  readonly transportKind?: string
  readonly tokenKind?: string
}

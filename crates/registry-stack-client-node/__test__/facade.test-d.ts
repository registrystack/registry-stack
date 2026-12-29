import './casework-review-policy.test-d'
import { booking, breg, casework, discovery, documentGeneration, documents, evidence, notifications } from '..'

const visitPermissions: casework.BookingTaskPermission[] = [{ service: 'clinic', location: 'north', actions: ['read'] }]
const bookingBounds = { type: 'booking', permissions: visitPermissions } satisfies casework.TaskGrantBounds
const historicalBounds = { type: 'scheduling', permissions: visitPermissions } satisfies casework.TaskGrantView['bounds']
bookingBounds satisfies casework.TaskTemplatePreview['bounds']
// @ts-expect-error Only retained grant views may carry the historical discriminator.
historicalBounds satisfies casework.TaskTemplatePreview['bounds']

const generator = new documentGeneration.DocumentGenerationClient({ baseUrl: 'https://generation.example.invalid/' })
void generator.render('fixture-token', 'receipt', { issuedAt: '2026-02-01T00:00:00Z', data: {} })
// @ts-expect-error custody belongs to Document Store
void generator.listDocuments
const bregClient = new breg.BaseRegistryClient({ baseUrl: 'https://registry.example.invalid/' })
const discoveryClient = new discovery.DiscoveryClient({
  baseUrl: 'https://discovery.example.invalid/',
  maximumResponseBytes: 1500,
  trustedRootCertificates: '-----BEGIN CERTIFICATE-----\nplaceholder\n-----END CERTIFICATE-----',
})
const evidenceClient = new evidence.EvidenceClient({
  baseUrl: 'https://evidence.example.invalid/',
  trustedJwks: { keys: [] },
  revokedKeyIds: [],
  token: { static: 'placeholder-token' },
})
const statusCheckingEvidenceClient = new evidence.EvidenceClient({
  baseUrl: 'https://evidence.example.invalid/',
  trustedJwks: { keys: [] },
  revokedKeyIds: [],
  token: { static: 'placeholder-token' },
  statusWhenUnavailable: 'accept',
})
void statusCheckingEvidenceClient
new evidence.EvidenceClient({
  baseUrl: 'https://evidence.example.invalid/',
  trustedJwks: { keys: [] },
  revokedKeyIds: [],
  token: { static: 'placeholder-token' },
  // @ts-expect-error the status list bound is fixed, not configured
  maximumStatusListBytes: 1_048_576,
})
new evidence.EvidenceClient({
  baseUrl: 'https://evidence.example.invalid/',
  trustedJwks: { keys: [] },
  revokedKeyIds: [],
  token: { static: 'placeholder-token' },
  // @ts-expect-error an unavailable status is refused or accepted, nothing else
  statusWhenUnavailable: 'ignore',
})
declare const verifiedEvidence: evidence.VerifiedEvidence
const credentialStatus: 'valid' | 'suspended' | 'revoked' | 'unavailable' | undefined =
  verifiedEvidence.credentialStatus
void credentialStatus
declare const progressiveResult: evidence.AudienceScopedResult
const progressiveCredentialStatus: 'valid' | 'suspended' | 'revoked' | 'unavailable' | null =
  progressiveResult.credentialStatus
void progressiveCredentialStatus
const caseworkClient = new casework.CaseworkClient({
  baseUrl: 'https://casework.example.invalid/', maximumResponseBytes: 1500,
})
const notificationsClient = new notifications.NotificationsClient({
  baseUrl: 'https://notifications.example.invalid/',
  attemptTimeoutMilliseconds: 5_000,
  maximumResponseBytes: 1500,
  maximumMutationRetries: 1,
  trustedRootCertificates: '-----BEGIN CERTIFICATE-----\nplaceholder\n-----END CERTIFICATE-----',
})
const bookingClient = new booking.BookingClient({
  baseUrl: 'https://booking.example.invalid/',
  attemptTimeoutMilliseconds: 5_000,
  maximumResponseBytes: 1500,
  maximumMutationRetries: 1,
  trustedRootCertificates: '-----BEGIN CERTIFICATE-----\nplaceholder\n-----END CERTIFICATE-----',
})
// @ts-expect-error the public response-bound name is maximumResponseBytes
new notifications.NotificationsClient({ baseUrl: 'https://notifications.example.invalid/', maxResponseBytes: 1500 })
// @ts-expect-error the public attempt-timeout name is attemptTimeoutMilliseconds
new notifications.NotificationsClient({ baseUrl: 'https://notifications.example.invalid/', requestTimeoutMilliseconds: 5_000 })
// @ts-expect-error the public retry name is maximumMutationRetries
new booking.BookingClient({ baseUrl: 'https://booking.example.invalid/', maxMutationRetries: 1 })
// @ts-expect-error null is not an omission in JavaScript configuration
new booking.BookingClient({ baseUrl: 'https://booking.example.invalid/', userAgent: null })

bregClient.listRecords('people', { limit: 25 })
void bregClient.registryContract('reader').then((metadata) => {
  const datasets: ReadonlyArray<breg.BRegStatisticalDatasetDescriptor> | null =
    metadata.statisticalDatasets
  if (datasets?.[0]) {
    datasets[0].periodKind satisfies 'flow' | 'stock'
  }
})
breg.verifyHookDelivery({
  headers: { 'webhook-signature': 'v1,opaque' },
  body: Buffer.from('{}'),
  key: Buffer.alloc(32),
  previousKey: Buffer.alloc(32, 1),
}).timestamp.toUpperCase()
// @ts-expect-error Structural validation uses its explicit canonical name.
void discovery.validateSelection
declare const selection: discovery.EvidenceServiceSelection
const checked: discovery.EvidenceServiceSelection = discovery.validateSelectionStructure(selection)
const accepted: discovery.AcceptedServiceSelection<discovery.EvidenceServiceSelection> =
  discovery.acceptSelection(checked, (candidate) => candidate.serviceKind === 'evidence')
void accepted
void discoveryClient
void caseworkClient.description('header.payload.signature', 'staff')
declare const producerReview: casework.ReviewCreateRequest
const canonicalDigest: casework.ContentDigest = casework.submissionDigest('requester', producerReview.subject.source, producerReview)
void canonicalDigest
const operatorQuery: casework.OperatorReviewRequestQuery = { state: 'closed', minAgeSeconds: 300 }
void caseworkClient.operatorReviewRequests('fixture', 'operator', operatorQuery).then(async ({ value }) => {
  const { requestId } = value.items[0]
  await caseworkClient.operatorReviewRequest('fixture', 'operator', requestId)
  const deliveries = await caseworkClient.completionDeliveries('fixture', 'operator', { requestId })
  const { eventId } = deliveries.value.items[0]
  const event = await caseworkClient.completionDelivery('fixture', 'operator', eventId)
  const failure: casework.CompletionFailureClass | undefined = event.value.lastFailureClass
  void failure
})
const supervisoryLookup: casework.SupervisoryReviewTaskQuery = {
  requestId: '00000000-0000-0000-0000-000000000009', queue: 'review', limit: 25,
}
void caseworkClient.supervisoryReviewTasks('header.payload.signature', 'supervisor', supervisoryLookup)
const ownLookup: casework.OwnReviewDecisionQuery = { queue: 'review', limit: 25 }
void caseworkClient.ownReviewDecisions('header.payload.signature', 'staff', ownLookup).then((page) => {
  const row: casework.OwnReviewDecision | undefined = page.value.items[0]
  const pinnedLabel: string | undefined = row?.decisionReceipt.outcomeLabel
  void pinnedLabel
})
void caseworkClient.reviewAccountability('header.payload.signature', 'supervisor', '00000000-0000-0000-0000-000000000009').then((record) => {
  const selected: casework.ReviewDecisionReceipt | undefined = record.value.decisionReceipt
  void selected
})
const reviewer = { issuer: 'https://idp.example.invalid/', subject: 'reviewer' }
void caseworkClient.assignReviewTask(
  'header.payload.signature', 'supervisor', 'task-1', 1, 'assign-1',
  { assignee: reviewer }, 'source-reviewer',
)
void caseworkClient.delegateReviewTask(
  'header.payload.signature', 'staff', 'task-1', 1, 'delegate-1',
  { delegate: reviewer }, 'source-reviewer',
)
void caseworkClient.reviewTaskDraft(
  'header.payload.signature', 'staff', 'task-1', 'source-reviewer',
)
void caseworkClient.saveReviewTaskDraft(
  'header.payload.signature', 'staff', 'task-1', 1, 'draft-1',
  { body: { note: 'Check the source context' } }, 'source-reviewer',
)
void caseworkClient.deleteReviewTaskDraft(
  'header.payload.signature', 'staff', 'task-1', 2, 'draft-2', 'source-reviewer',
)
void caseworkClient.attachReviewTaskFile(
  'header.payload.signature', 'staff', 'task-1', 'application/pdf', Buffer.from('report'),
)
void notificationsClient.submit('header.payload.signature', 'reminder-1', {
  senderProfile: 'reminders-sms',
  to: { phone: '+15550100' },
  content: { text: 'Appointment tomorrow' },
})
void bookingClient.getBooking('fixture-token').then(({ value }) => {
  const projectId: string = value.projectId
  void projectId
})
void bookingClient.availability('header.payload.signature', 'clinic-visit', {
  start: '2026-10-06T08:00:00Z',
  limit: 10,
})
void bookingClient.createAppointment('header.payload.signature', 'book-1', { hold: 'hold-1' })

// The progressive request surface refines the generated declaration: it names
// the request shape and discriminates the result on its response format.
async function readEvidence(): Promise<Buffer | string> {
  const result = await evidenceClient.request({
    handle: 'example-requirement',
    selectors: { identifier: 'example' },
  })
  return result.responseFormat === 'signed-jws' ? result.assertion : result.credential
}
void readEvidence

// @ts-expect-error the pre-1.0 progressive `requirement` alias is removed
void evidenceClient.request({ requirement: 'example-requirement', selectors: { identifier: 'example' } })

const evidenceBaseConfig = {
  baseUrl: 'https://evidence.example.invalid/',
  trustedJwks: { keys: [] },
  revokedKeyIds: [],
}
const evidencePrivateKeyJwt: evidence.PrivateKeyJwtConfig = {
  tokenEndpoint: 'https://issuer.example.invalid/token',
  clientId: 'client-1',
  clientKey: { kty: 'OKP', crv: 'Ed25519', x: 'placeholder', d: 'placeholder' },
  audience: 'https://issuer.example.invalid',
}
const evidenceExchangeClient: evidence.EvidenceExchangeClientConfig = {
  tokenEndpoint: 'https://issuer.example.invalid/token',
  clientId: 'client-1',
  clientKey: { kty: 'OKP', crv: 'Ed25519', x: 'placeholder', d: 'placeholder' },
  audience: 'https://issuer.example.invalid',
  resource: 'urn:registry:evidence',
  scopes: ['evidence:request'],
}
const evidenceFirstPartyContext = {
  issuer: 'https://issuer.example.invalid',
  subject: 'staff-1',
  audience: 'https://issuer.example.invalid',
  generation: 'gen-1',
  deadlineSeconds: 1_900_000_000,
}
const evidenceGrantContext = {
  ...evidenceFirstPartyContext,
  grantId: 'grant-1',
}
const evidenceFirstPartySource = {
  key: { kty: 'OKP', crv: 'Ed25519', x: 'placeholder', d: 'placeholder' },
  attributes: { registry_actor_kind: 'human' },
}
const evidenceRemoteSource: evidence.EvidenceExchangeRemoteSourceConfig = {
  endpoint: 'https://authority.example.invalid/v1/assertions',
  bootstrap: evidenceExchangeClient,
  bootstrapResource: 'urn:registry:authority',
  bootstrapScope: 'authority:assert',
}

const evidenceStaticToken: evidence.EvidenceTokenConfig = { static: 'placeholder-token' }
const evidenceFirstPartyExchange = {
  client: evidenceExchangeClient,
  context: evidenceFirstPartyContext,
  firstParty: evidenceFirstPartySource,
} satisfies evidence.EvidenceExchangeAuthorizationConfig
const evidenceRemoteExchange = {
  client: evidenceExchangeClient,
  context: evidenceGrantContext,
  remote: evidenceRemoteSource,
} satisfies evidence.EvidenceExchangeAuthorizationConfig
const evidenceFirstPartyAuth = { exchange: evidenceFirstPartyExchange }
const evidenceRemoteAuth = { exchange: evidenceRemoteExchange }
const evidenceNullGrantContext = { ...evidenceFirstPartyContext, grantId: null }

// Valid EvidenceClient constructions across token and exchange authorization arms.
new evidence.EvidenceClient({ ...evidenceBaseConfig, token: { privateKeyJwt: evidencePrivateKeyJwt } })
new evidence.EvidenceClient({ ...evidenceBaseConfig, authorization: evidenceFirstPartyAuth })
new evidence.EvidenceClient({ ...evidenceBaseConfig, authorization: evidenceRemoteAuth })
evidence.EvidenceClient.fromProfileWithAuthorization('client.json', evidenceFirstPartyAuth)
evidence.EvidenceClient.fromProfileWithAuthorization('client.json', evidenceRemoteAuth)
type AnnotatedEvidenceClientConfig = evidence.EvidenceClientConfig & { deploymentName: string }
const annotatedEvidenceConfig: AnnotatedEvidenceClientConfig = {
  ...evidenceBaseConfig,
  token: evidenceStaticToken,
  deploymentName: 'example',
}
new evidence.EvidenceClient(annotatedEvidenceConfig)

// Invalid EvidenceClientConfig authentication pairings (neither and both).
// @ts-expect-error EvidenceClientConfig requires either token or authorization.
new evidence.EvidenceClient({ ...evidenceBaseConfig })
// @ts-expect-error EvidenceClientConfig refuses both token and first-party authorization.
new evidence.EvidenceClient({ ...evidenceBaseConfig, token: evidenceStaticToken, authorization: evidenceFirstPartyAuth })
// @ts-expect-error EvidenceClientConfig refuses both token and remote authorization.
new evidence.EvidenceClient({ ...evidenceBaseConfig, token: evidenceStaticToken, authorization: evidenceRemoteAuth })

// Invalid exchange source and context pairings (mismatched grantId, both sources, neither source).
// @ts-expect-error A first-party exchange context cannot carry grantId.
new evidence.EvidenceClient({ ...evidenceBaseConfig, authorization: { exchange: { ...evidenceFirstPartyExchange, context: evidenceGrantContext } } })
// @ts-expect-error A remote exchange authority requires grantId on the context.
new evidence.EvidenceClient({ ...evidenceBaseConfig, authorization: { exchange: { ...evidenceRemoteExchange, context: evidenceFirstPartyContext } } })
// @ts-expect-error An exchange refuses both firstParty and remote without grantId.
new evidence.EvidenceClient({ ...evidenceBaseConfig, authorization: { exchange: { ...evidenceFirstPartyExchange, remote: evidenceRemoteSource } } })
// @ts-expect-error An exchange refuses both firstParty and remote with grantId.
new evidence.EvidenceClient({ ...evidenceBaseConfig, authorization: { exchange: { ...evidenceRemoteExchange, firstParty: evidenceFirstPartySource } } })
// @ts-expect-error An exchange requires either firstParty or remote without grantId.
new evidence.EvidenceClient({ ...evidenceBaseConfig, authorization: { exchange: { client: evidenceExchangeClient, context: evidenceFirstPartyContext } } })
// @ts-expect-error An exchange requires either firstParty or remote with grantId.
new evidence.EvidenceClient({ ...evidenceBaseConfig, authorization: { exchange: { client: evidenceExchangeClient, context: evidenceGrantContext } } })
// @ts-expect-error fromProfileWithAuthorization refuses firstParty with grantId.
evidence.EvidenceClient.fromProfileWithAuthorization('client.json', { exchange: { ...evidenceFirstPartyExchange, context: evidenceGrantContext } })
// @ts-expect-error fromProfileWithAuthorization refuses remote without grantId.
evidence.EvidenceClient.fromProfileWithAuthorization('client.json', { exchange: { ...evidenceRemoteExchange, context: evidenceFirstPartyContext } })
// @ts-expect-error A first-party exchange context refuses null grantId.
evidence.EvidenceClient.fromProfileWithAuthorization('client.json', { exchange: { ...evidenceFirstPartyExchange, context: evidenceNullGrantContext } })
// @ts-expect-error A remote exchange context refuses null grantId.
evidence.EvidenceClient.fromProfileWithAuthorization('client.json', { exchange: { ...evidenceRemoteExchange, context: evidenceNullGrantContext } })

// The unified package bypasses each standalone napi-rs loader, so its product
// namespaces cannot expose the generated loader diagnostic.
type HasNoLoaderTarget<T> = '__napiBindingTarget' extends keyof T ? false : true
type Assert<T extends true> = T
type DiscoveryHasNoLoaderTarget = Assert<HasNoLoaderTarget<typeof discovery>>
type EvidenceHasNoLoaderTarget = Assert<HasNoLoaderTarget<typeof evidence>>
type BregHasNoLoaderTarget = Assert<HasNoLoaderTarget<typeof breg>>
type CaseworkHasNoLoaderTarget = Assert<HasNoLoaderTarget<typeof casework>>
type NotificationsHasNoLoaderTarget = Assert<HasNoLoaderTarget<typeof notifications>>
type BookingHasNoLoaderTarget = Assert<HasNoLoaderTarget<typeof booking>>
type DocumentGenerationHasNoLoaderTarget = Assert<HasNoLoaderTarget<typeof documentGeneration>>

// @ts-expect-error Product query vocabularies remain distinct.
bregClient.listRecords('people', { pageSize: 25 })
// @ts-expect-error A Booking appointment confirms a hold or books directly, never both.
void bookingClient.createAppointment('header.payload.signature', 'book-2', {
  hold: 'hold-1',
  admission: {
    offering: 'clinic-visit',
    start: '2026-10-06T08:00:00Z',
    party: { recipients: 1, attendees: 1 },
    policyRevision: 1,
    capabilities: [],
    prerequisites: [],
  },
})

void notificationsClient.messageReceipt('header.payload.signature', 'original-notice', {
  senderProfile: 'reminders-sms', to: { phone: '+15550100' }, content: { text: 'Appointment tomorrow' },
})
void bookingClient.appointmentReceipt('header.payload.signature', 'original-booking', { hold: 'hold-1' })
const unresolvedMessage: notifications.NotificationsProblemCode = 'receipt.unresolved'
const unresolvedAppointment: booking.BookingProblemCode = 'receipt.unresolved'
void unresolvedMessage
void unresolvedAppointment

void caseworkClient.previewReviewTaskTemplates('token', 'staff', { taskId: 'task-1', sourceProfile: 'source-reviewer' })
void caseworkClient.listReviewTaskGrants('token', 'staff', { taskId: 'task-1' })
// @ts-expect-error the unified facade rejects the old positional source profile/task ID read
void caseworkClient.previewReviewTaskTemplates('token', 'staff', 'source-reviewer', 'task-1')
// @ts-expect-error the unified facade rejects the old positional source profile/task ID read
void caseworkClient.listReviewTaskGrants('token', 'staff', 'source-reviewer', 'task-1')

const documentsClient = new documents.DocumentsClient({
  baseUrl: 'https://documents.example.invalid/',
  maximumDownloadBytes: 1_048_576,
})
void documentsClient.listDocuments('holder-token', { cursor: 'next' })
void documentsClient.downloadContent('recipient-token', 'documentId', 'versionId', 'expectedDigest')
// @ts-expect-error downloads require the digest of the selected version
void documentsClient.downloadContent('recipient-token', 'documentId', 'versionId')

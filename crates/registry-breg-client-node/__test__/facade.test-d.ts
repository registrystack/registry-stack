import {
  BaseRegistryClient,
  BaseRegistryClientError,
  BRegActionTargetConditions,
  BRegBatchBinding,
  BRegCreateBinding,
  BRegActionBinding,
  BRegIngestionChunk,
  BRegMetadata,
  BRegPatchBinding,
  BRegPreparedAction,
  BRegPreparedCreate,
  BRegRecoveredAction,
  BRegRecoveredCreate,
  BRegProposal,
  BRegProposalDocument,
  BRegProposalGetBinding,
  BRegProposalCollection,
  BRegPreparedProposal,
  BRegTombstoneBinding,
  AsOfListContinuation,
  CurrentListContinuation,
  GeoJsonListContinuation,
  GeoJsonGeometry,
  RelationshipListContinuation,
  SnapshotListContinuation,
  ListContinuation,
  ListOptions,
  RecordEnvelope,
  VerifiedHookDelivery,
  HookVerificationRefusalCode,
  STATISTICS_TOTAL_TABLE,
  verifyHookDelivery,
} from '..'

declare const client: BaseRegistryClient
declare const additionProposal: BRegProposal
declare const additionDocument: BRegProposalDocument
const proposalStatus: import('..').BRegProposalStatus | undefined = additionDocument.status
void proposalStatus
// @ts-expect-error The served status vocabulary is closed.
const invalidProposalStatus: import('..').BRegProposalStatus = 'queued'
void invalidProposalStatus
client.addProposalAddition(additionProposal, 'other', 'text/plain', Buffer.from('support'), 'addition-one')
client.downloadProposalAddition(additionProposal, '00000000-0000-4000-8000-000000000002')
additionDocument.additions?.other?.items[0]?.addedAt.toUpperCase()
// @ts-expect-error Added file bytes use Buffer rather than a JSON string.
client.addProposalAddition(additionProposal, 'other', 'text/plain', 'support', 'addition-one')
new BaseRegistryClient({
  baseUrl: 'https://registry.example.test/',
  maximumResponseBytes: 8 * 1024 * 1024,
  trustedRootCertificates: '-----BEGIN CERTIFICATE-----\nplaceholder\n-----END CERTIFICATE-----',
})
// @ts-expect-error The abbreviated response-bound spelling is retired.
new BaseRegistryClient({ baseUrl: 'https://registry.example.test/', maxResponseBytes: 1024 })
// @ts-expect-error Optional configuration values are omitted rather than set to null.
new BaseRegistryClient({ baseUrl: 'https://registry.example.test/', maximumResponseBytes: null })
declare const failure: BaseRegistryClientError
if (failure.constraint?.constraintKind === 'compare') {
  failure.constraint.left.toUpperCase()
  failure.constraint.right.toUpperCase()
  // @ts-expect-error Compare constraints name left and right fields.
  failure.constraint.field.toUpperCase()
} else if (failure.constraint) {
  failure.constraint.field.toUpperCase()
  // @ts-expect-error Single-field constraints do not name a left field.
  failure.constraint.left.toUpperCase()
}
declare const create: BRegCreateBinding
declare const patch: BRegPatchBinding
declare const metadata: BRegMetadata
declare const record: RecordEnvelope
declare const continuation: ListContinuation
declare const preparedAction: BRegPreparedAction
declare const preparedCreate: BRegPreparedCreate
declare const proposal: BRegProposal
declare const proposalGet: BRegProposalGetBinding
declare const proposalCollection: BRegProposalCollection
client.listProposalsJson(proposalCollection, '{"limit":1}')
client.prepareProposalJson(proposal, 'edit', '{"input":{"wide":9223372036854775807}}', 'exact-key')
// @ts-expect-error Exact Proposal methods require JSON text.
client.prepareProposalJson(proposal, 'edit', {input: {}}, 'exact-key')
// @ts-expect-error Exact Proposal listing requires JSON text.
client.listProposalsJson(proposalCollection, {})
declare const preparedProposal: BRegPreparedProposal
declare const recoveredAction: BRegRecoveredAction
declare const recoveredCreate: BRegRecoveredCreate
declare const immediateAction: BRegActionBinding
declare const conditions: BRegActionTargetConditions
client.getProposal(metadata.selectProposalGet('reviewer'), '00000000-0000-4000-8000-000000000001')
client.getProposal(proposalGet, proposal.identifier)
// @ts-expect-error Get capability comes only from caller-visible metadata.
new BRegProposalGetBinding()
declare const batch: BRegBatchBinding
declare const chunk: BRegIngestionChunk
declare const tombstone: BRegTombstoneBinding
declare const currentContinuation: CurrentListContinuation
declare const asOfContinuation: AsOfListContinuation
declare const snapshotContinuation: SnapshotListContinuation
declare const relationshipContinuation: RelationshipListContinuation
declare const geoJsonContinuation: GeoJsonListContinuation
declare const geometry: GeoJsonGeometry
if (geometry.type === 'Polygon') {
  geometry.coordinates[0]?.[0]?.[0].toFixed()
} else if (geometry.type === 'MultiPolygon') {
  geometry.coordinates[0]?.[0]?.[0]?.[1].toFixed()
} else {
  geometry.coordinates[0].toFixed()
}

metadata.actions[0]?.inputs[0]?.schemaJson.toUpperCase()
metadata.actions[0]?.attachments[0]?.contentTypes[0]?.toUpperCase()
metadata.actions[0]?.attachments[0]?.maximumBytes.toFixed()
metadata.actions[0]?.review satisfies 'none' | 'required' | (string & {}) | null | undefined
metadata.actions[0]?.application satisfies 'manual' | 'automatic' | (string & {}) | null | undefined
// @ts-expect-error An older server publishes no review, so the value can be null.
metadata.actions[0]?.review.toUpperCase()
// @ts-expect-error An older server publishes no application, so the value can be null.
metadata.actions[0]?.application.toUpperCase()
metadata.proposalActions[0]?.actionId.toUpperCase()
metadata.proposalActions[0]?.accessProfile.toUpperCase()
metadata.proposalActions[0]?.operations[0]?.toUpperCase()
metadata.proposalActions[0]?.readableInputs[0]?.toUpperCase()
metadata.proposalActions[0]?.readableContextFields[0]?.toUpperCase()
// @ts-expect-error Inventory is descriptive and read-only.
metadata.proposalActions[0].operations.push('apply')

if (metadata.statisticalDatasets !== null) {
  const dataset = metadata.statisticalDatasets[0]
  dataset?.id.toUpperCase()
  dataset?.unitType.toUpperCase()
  dataset?.disclosure.method satisfies 'minimum-count-and-rounding' | 'exact-public-values'
  dataset?.periodKind satisfies 'flow' | 'stock'
  dataset?.granularity satisfies 'day' | 'month' | 'quarter' | 'year'
  dataset?.dimensions[0]?.codes[0]?.toUpperCase()
}

const verifiedHook: VerifiedHookDelivery = verifyHookDelivery({
  headers: { 'webhook-signature': 'v1,opaque' },
  body: Buffer.from('{}'),
  key: Buffer.alloc(32),
  previousKey: Buffer.alloc(32, 1),
})
verifiedHook.id.toUpperCase()
verifiedHook.source.toUpperCase()
verifiedHook.type.toUpperCase()
verifiedHook.time.toUpperCase()
verifiedHook.dataschema.toUpperCase()
verifiedHook.timestamp.toUpperCase()
verifiedHook.body.byteLength.toFixed()
const webhookRefusal: HookVerificationRefusalCode = 'signature-mismatch'
webhookRefusal.toUpperCase()
const staleRefusal: HookVerificationRefusalCode = 'stale-delivery'
staleRefusal.toUpperCase()
verifyHookDelivery({ headers: {}, body: Buffer.from('{}'), key: Buffer.alloc(32), maxSkewSeconds: 60 })
verifyHookDelivery({ headers: {}, body: Buffer.from('{}'), key: Buffer.alloc(32), callerEnforcedFreshness: true })
// @ts-expect-error The window is a number of seconds.
verifyHookDelivery({ headers: {}, body: Buffer.from('{}'), key: Buffer.alloc(32), maxSkewSeconds: '60' })
// @ts-expect-error Hook bodies must remain exact bytes.
verifyHookDelivery({ headers: {}, body: '{}', key: Buffer.alloc(32) })
// @ts-expect-error Header values must be exact strings.
verifyHookDelivery({ headers: { 'webhook-id': 1 }, body: Buffer.from('{}'), key: Buffer.alloc(32) })

const options: ListOptions = { limit: 25, filter: 'status eq active', count: true, bbox: ['100.1', '13.1', '100.2', '13.2'] }
client.listRecords('people', options)
client.recordSchema('person')
// @ts-expect-error The entity-named schema method is retired.
client.entitySchema('person')
client.createRecord(create, { name: 'Ada' }, 'create-person-1')
client.patchRecord(patch, '9f6973f9-10b3-4c58-b41b-494cba26796f', '"breg-1"', [
  { op: 'replace', field: 'name', value: 'Grace' },
], 'patch-person-1')
client.recordRevisions('people', '9f6973f9-10b3-4c58-b41b-494cba26796f', 'auditor')
client.downloadRecordAttachment('people', '9f6973f9-10b3-4c58-b41b-494cba26796f', 'photo', 'auditor').then(outcome => {
  const digest: string | undefined = outcome.reprDigest
  void digest
})
// @ts-expect-error The slot is required.
client.downloadRecordAttachment('people', '9f6973f9-10b3-4c58-b41b-494cba26796f')
client.getRecordRevision('people', '9f6973f9-10b3-4c58-b41b-494cba26796f', 2)
client.getGeoJsonRecord('people', '9f6973f9-10b3-4c58-b41b-494cba26796f')
client.getGeoJsonRecordJson('people', '9f6973f9-10b3-4c58-b41b-494cba26796f')
client.listGeoJsonRecords('people', { bbox: ['100.1', '13.1', '100.2', '13.2'] })
client.listGeoJsonRecordsJson('people')
client.continueGeoJsonList(geoJsonContinuation)
client.continueGeoJsonListJson(geoJsonContinuation)
client.listCurrentRecords('people')
client.listCurrentRecordsJson('people')
client.continueCurrentList(currentContinuation)
client.continueCurrentListJson(currentContinuation)
client.listRecordsAsOf('people', { asOf: '2026-09-10T00:00:00Z' })
client.listRecordsAsOfJson('people', { asOf: '2026-09-10T00:00:00Z' })
client.continueAsOfList(asOfContinuation)
client.continueAsOfListJson(asOfContinuation)
client.listSnapshotRecords('people', { snapshot: 'breg1_opaque', validAt: '2026-09-10T00:00:00Z' })
client.listSnapshotRecordsJson('people')
client.continueSnapshotList(snapshotContinuation)
client.continueSnapshotListJson(snapshotContinuation)
client.listRelationshipRecords('people', '9f6973f9-10b3-4c58-b41b-494cba26796f', 'related')
client.listRelationshipRecordsJson('people', '9f6973f9-10b3-4c58-b41b-494cba26796f', 'related')
client.continueRelationshipList(relationshipContinuation)
client.continueRelationshipListJson(relationshipContinuation)
client.actionTargetConditions(immediateAction, { targetId: '9f6973f9-10b3-4c58-b41b-494cba26796f' })
client.actionTargetConditionsJson(immediateAction, '{"targetId":"9f6973f9-10b3-4c58-b41b-494cba26796f"}')
client.invokeAction(immediateAction, { targetId: '9f6973f9-10b3-4c58-b41b-494cba26796f' }, 'invoke-1', conditions)
client.invokeActionJson(immediateAction, '{"targetId":"9f6973f9-10b3-4c58-b41b-494cba26796f"}', 'invoke-2', conditions)
const actionBytes: Buffer = client.prepareAction(immediateAction, { targetId: '9f6973f9-10b3-4c58-b41b-494cba26796f' }, 'invoke-3', conditions).toBytes()
client.prepareActionJson(immediateAction, '{"targetId":"9f6973f9-10b3-4c58-b41b-494cba26796f"}', 'invoke-4', conditions).toBytes()
BRegPreparedAction.fromBytes(actionBytes)
client.recoverAction(immediateAction, preparedAction, { targetId: '9f6973f9-10b3-4c58-b41b-494cba26796f' }, 'invoke-3')
client.recoverActionJson(immediateAction, preparedAction, '{"targetId":"9f6973f9-10b3-4c58-b41b-494cba26796f"}', 'invoke-4')
client.executeRecoveredAction(immediateAction, recoveredAction).then(outcome => outcome.value.applicationId)
client.executeRecoveredActionJson(immediateAction, recoveredAction).then(outcome => outcome.valueJson)
// @ts-expect-error Recovery needs the original idempotency key, never a fresh one.
client.recoverAction(immediateAction, preparedAction, { targetId: '9f6973f9-10b3-4c58-b41b-494cba26796f' })
client.batchRecords(batch, { items: [{ operation: 'create', data: { name: 'Ada' } }], changeContext: { kind: 'correction', reasonCode: 'source-fix' } }, 'batch-1')
  .then((outcome): string => outcome.value.results[0].record.revisionId)
client.batchRecordsJson(batch, '{"items":[{"operation":"create","data":{"name":"Ada"}}]}', 'batch-2')
client.tombstoneRecord(tombstone, '9f6973f9-10b3-4c58-b41b-494cba26796f', '"breg-1"', 'remove-1')
client.tombstoneRecordJson(tombstone, '9f6973f9-10b3-4c58-b41b-494cba26796f', '"breg-1"', 'remove-2')
client.createIngestionRun('people', {
  operation: 'create',
  profileId: 'facility-operator',
  packageRevision: 'revision-1',
  schemaFingerprint: 'fingerprint-1',
  inputDigest: 'a'.repeat(64),
  inputLength: 640,
  itemCount: 5,
  chunkCount: 2,
  chunkAlgorithmVersion: 'greedy-canonical-http-batch-v1',
})
client.listIngestionRuns('people', { accessProfile: 'auditor', limit: 25, cursor: 'opaque', status: 'open', inputDigest: 'a'.repeat(64) })
client.readIngestionRun('people', '9f6973f9-10b3-4c58-b41b-494cba26796f', 'auditor')
client.readIngestionRun('people', '9f6973f9-10b3-4c58-b41b-494cba26796f')
client.submitIngestionChunk('people', '9f6973f9-10b3-4c58-b41b-494cba26796f', chunk, 'facility-operator')
client.cancelIngestionRun('people', '9f6973f9-10b3-4c58-b41b-494cba26796f', 'auditor')
client.cancelIngestionRun('people', '9f6973f9-10b3-4c58-b41b-494cba26796f')
client.ingestionChunkReceipt('people', '9f6973f9-10b3-4c58-b41b-494cba26796f', 1, 'facility-operator')
  .then((outcome): string => outcome.value.batch.results[0].etag)
// @ts-expect-error Chunk submissions and receipts must carry the run's access profile.
client.submitIngestionChunk('people', '9f6973f9-10b3-4c58-b41b-494cba26796f', chunk)
// @ts-expect-error Run list queries accept only the fields the route parses.
client.listIngestionRuns('people', { pageSize: 25 })
client.prepareCreate(create, { name: 'Ada' }, 'prepared-create-1').toBytes()
client.prepareCreateJson(create, '{"wide":9007199254740992}', 'prepared-create-2').toBytes()
BRegPreparedCreate.fromBytes(preparedCreate.toBytes())
client.recoverCreate(create, preparedCreate)
client.executeRecoveredCreate(create, recoveredCreate)
client.executeRecoveredCreateJson(create, recoveredCreate)
client.startProposal(immediateAction, {}, 'proposal-start')
client.executeRecoveredProposalStart(immediateAction, recoveredAction)
client.readProposal(proposal)
client.listProposals(metadata.selectProposals('author'), {})
client.prepareProposal(proposal, 'submit', {}, 'proposal-submit').toBytes()
// @ts-expect-error Proposal methods accept objects, not JSON text.
client.startProposal(immediateAction, '{}', 'proposal-start')
// @ts-expect-error Proposal methods accept objects, not JSON text.
client.listProposals(metadata.selectProposals('author'), '{}')
// @ts-expect-error Proposal methods accept objects, not JSON text.
client.prepareProposal(proposal, 'submit', '{}', 'proposal-submit')
BRegPreparedProposal.fromBytes(preparedProposal.toBytes())
client.recoverProposal(proposal, preparedProposal)
client.executeProposal(preparedProposal)
client.continueList(continuation)
record.data.recordId.toUpperCase()
record.data.revisionId.toUpperCase()
record.meta.registryId.toUpperCase()
record.meta.datasetId.toUpperCase()
record.meta.recordTypeId.toUpperCase()
continuation.registryIdentifier.toUpperCase()
continuation.datasetIdentifier.toUpperCase()
continuation.recordTypeIdentifier.toUpperCase()
if (metadata.etag !== null) metadata.etag.toUpperCase()

// @ts-expect-error Direct writes require metadata-selected opaque authority.
client.createRecord({}, { name: 'Ada' }, 'create-person-1')
// @ts-expect-error List options do not accept Relay page-size vocabulary.
client.listRecords('people', { pageSize: 25 })
// @ts-expect-error Base Registry Engine record formats are closed.
client.getRecord('people', '9f6973f9-10b3-4c58-b41b-494cba26796f', { format: 'geojson' })
// @ts-expect-error Continuations carry only the cursor's immutable collection binding.
client.continueList({ ...continuation, select: ['name'] })
// @ts-expect-error Continuations must preserve the complete collection binding.
client.continueList({
  route: 'records',
  cursor: 'opaque',
  format: 'json',
  datasetIdentifier: 'people',
  recordTypeIdentifier: 'person',
})
// @ts-expect-error Relay-only record members are not promised by BReg.
record.data.lifecycleState.toUpperCase()

client.createRecordJson(create, '{"wide":9007199254740992}', 'exact-create')
client.patchRecordJson(patch, '9f6973f9-10b3-4c58-b41b-494cba26796f', '"breg-1"', '[{"op":"remove","field":"name"}]', 'exact-patch')
client.getRecordJson('people', '9f6973f9-10b3-4c58-b41b-494cba26796f').then(result => result.valueJson.toUpperCase())
client.listRecordsJson('people').then(result => result.continuation?.cursor.toUpperCase())
client.lookupRecordJson('people', 'identifier', '{"name":"Ada"}')
metadata.operations.map(operation => operation.query?.filterableFields.map(field => field.apiName))
metadata.operations.map(operation => {
  const minimumLength: number | undefined = operation.query?.requiredFilters?.[0]?.minimumLength
  return minimumLength
})
metadata.operations.map(operation => operation.request.allowCreate === false)
// @ts-expect-error Exact JSON methods require text, not already coerced JavaScript values.
client.createRecordJson(create, { wide: 9007199254740992 }, 'exact-create')


client.statisticsLive('population', null, null, 'reader', 'csv').then((raw) => raw.reprDigest?.toUpperCase())
client.statisticsExact('population', '2025-01', '2025-03', 'reader', 'csv').then((raw) => raw.reprDigest?.toUpperCase())
client.statisticsExact('population', '2025-01', '2025-03')
// @ts-expect-error Both period bounds are required.
client.statisticsExact('population', '2025-01')
client.statisticsReleases('population', 50, null, 'reader', 'sha256:0000000000000000000000000000000000000000000000000000000000000000')
client.statisticsReleaseDefinitions('population', 'reader')
client.statisticsReleaseDryRun('population', '2025-01', 'provisional', 'publisher').then((raw) => raw.reprDigest?.toUpperCase())
client.statisticsRead({ dataset: 'population', operation: 'read-live', table: 'region', dimension: { region: ['north', '_U'] } }, 'csv')
client.statisticsRead({ dataset: 'population', operation: 'read-latest-release', period: '2025-01', table: STATISTICS_TOTAL_TABLE, definitionDigest: 'sha256:0000000000000000000000000000000000000000000000000000000000000000' })
client.statisticsBatchRead([{ dataset: 'population', operation: 'read-release-version', period: '2025-01', version: 2, table: STATISTICS_TOTAL_TABLE, measure: ['count'] }])
// @ts-expect-error an operation outside the closed set is refused
client.statisticsRead({ dataset: 'population', operation: 'read-everything' })
// @ts-expect-error The dry run takes no idempotency key.
client.statisticsReleaseDryRun('population', '2025-01', 'final', 'publisher', 'key')
// @ts-expect-error The release status is a closed vocabulary.
client.statisticsReleaseDryRun('population', '2025-01', 'draft', 'publisher')
// @ts-expect-error The access profile is required.
client.statisticsReleaseDryRun('population', '2025-01', 'final')

const once = new BaseRegistryClient({
  baseUrl: 'https://registry.example.test/',
  attemptTimeoutMilliseconds: 30_000,
  connectTimeoutMilliseconds: 10_000,
  maximumMutationRetries: 0,
})
void once
// @ts-expect-error Retired option names are refused before I/O.
new BaseRegistryClient({ baseUrl: 'https://registry.example.test/', requestTimeoutMilliseconds: 30_000 })
// @ts-expect-error Retired option names are refused before I/O.
new BaseRegistryClient({ baseUrl: 'https://registry.example.test/', maxMutationRetries: 0 })

function mayHaveTakenEffect(error: BaseRegistryClientError): boolean {
  const unknown: boolean = error.outcomeUnknown
  return unknown
}
void mayHaveTakenEffect

client.markProposalMessagesRead(proposal, proposal.identifier).then(value => {
  const marked: BRegProposal | null = value
  marked?.identifier.toUpperCase()
})
const messageBinding = metadata.selectProposalReviewContext('reviewer', 'correct')
client.readProposalReviewById(messageBinding, proposal.identifier).then(async ({value}) => {
  const sent = (await client.sendProposalMessageFromReview(messageBinding, value, 'Reply', 'reply-key')).value
  const marked = (await client.markProposalMessagesReadFromReview(messageBinding, value, proposal.identifier)).value
  sent satisfies import('..').BRegProposalDocument | import('..').BRegProposalReviewDocument | import('..').BRegProposalMessages
  marked satisfies typeof sent | null
  // @ts-expect-error A Mark Read reply can be bodyless.
  marked satisfies typeof sent
  if ('subject' in sent && sent.policy) {
    const policy = sent.policy
    policy.id.toUpperCase()
    // @ts-expect-error A frozen selection may carry the policy ID alone.
    policy.version.toUpperCase()
    if (policy.version !== undefined) {
      policy.version.toUpperCase()
      policy.digest.toUpperCase()
    } else {
      policy.digest satisfies undefined
    }
  }
})

type ReviewPolicy = NonNullable<import('..').BRegProposalReviewDocument['policy']>
const idOnlyPolicy: ReviewPolicy = {id: 'case-review'}
const pinnedPolicy: ReviewPolicy = {id: 'case-review', version: '2', digest: 'sha256:example'}
void idOnlyPolicy
void pinnedPolicy
// @ts-expect-error A version requires a digest.
const missingPolicyDigest: ReviewPolicy = {id: 'case-review', version: '2'}
// @ts-expect-error A digest requires a version.
const missingPolicyVersion: ReviewPolicy = {id: 'case-review', digest: 'sha256:example'}
void missingPolicyDigest
void missingPolicyVersion

client.readProposalReviewStatus(proposal).then(outcome => {
  const acceptedRequestId: string | undefined = outcome.value.requestId
  acceptedRequestId?.toUpperCase()
})
client.readProposalReviewStatusWithProgress(proposal).then(outcome => {
  const progressCode: string | undefined = outcome.value.progressCode
  progressCode?.toUpperCase()
})
client.readProposalSubmission(proposal, 1).then(outcome => {
  const status: 'approved' | 'rejected' | 'changes-requested' | 'answered' | undefined = outcome.value.decision?.status
  const publicReason: string | undefined = outcome.value.decision?.publicReason
  const refusal: 'review.initiator-required' | 'review.initiator-excluded' | 'review.policy-mismatch' | 'review.refused' | undefined = outcome.value.handoffRefusal?.code
  const guardSource: string | undefined = outcome.value.submitGuards?.[0]?.sourceLabel
  void status
  void refusal
  void guardSource
  publicReason?.toUpperCase()
})

client.readProposalReviewContextBatch(metadata.selectProposalReviewContext('reviewer', 'correct'), []).then(outcome => {
  outcome.value.forEach(context => {
    const id: string | undefined = context?.id
    id?.toUpperCase()
  })
})

// Invocation control stays separate from JSON/query options and never reaches writes.
const readAbort = new AbortController()
declare const cancellableClient: BaseRegistryClient
declare const cancellableContinuation: ListContinuation
cancellableClient.getRecordJson('records', 'id', undefined, { signal: readAbort.signal })
cancellableClient.listRecords('records', { accessProfile: 'reader' }, { signal: readAbort.signal })
cancellableClient.continueListJson(cancellableContinuation, { signal: readAbort.signal })
cancellableClient.registryContract(undefined, { signal: readAbort.signal })
// @ts-expect-error signals are not wire record options
cancellableClient.getRecord('records', 'id', { signal: readAbort.signal })
// @ts-expect-error cancellation is not an option on mutations
cancellableClient.cancelIngestionRun('records', 'run', undefined, { signal: readAbort.signal })

// Availability sits beside one Record and on each Record of a collection.
cancellableClient.getRecord('records', 'id', { includeActions: true }).then(outcome => {
  const available: boolean | null | undefined = outcome.value.actions?.[0]?.availability.available
  void available
  // @ts-expect-error availability is not a typed member of the Record itself
  outcome.value.data.actions?.[0]?.availability
})
cancellableClient.listRecords('records', { includeActions: true, actions: ['close'] }).then(outcome => {
  const item = outcome.value.items[0]
  const kind: 'immediate' | 'proposal' | undefined = item?.actions?.[0]?.kind
  const available: boolean | null | undefined = item?.actions?.[0]?.availability.available
  const checked: ReadonlyArray<'guards'> | undefined = outcome.value.actionsChecked
  void kind
  void available
  void checked
})

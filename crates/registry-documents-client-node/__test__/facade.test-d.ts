import {
  DocumentsClient, DocumentsClientError, DocumentAction, DocumentStatus, DocumentsProblemCode,
  DocumentsOutcome, DocumentPage, DocumentGrantView, OperatorActionRequest, WorkState,
} from '..'

declare const token: string
declare const digest: string
declare const bytes: Uint8Array

async function documents(client: DocumentsClient, action: OperatorActionRequest) {
  const page: DocumentsOutcome<DocumentPage> = await client.listDocuments(token, { limit: 10 })
  const document = page.value.items[0]
  const actions: readonly DocumentAction[] = document.actions
  const status: DocumentStatus = document.version.status
  const { value: reserved } = await client.reserveDocument(token, 'reservation', {
    policyId: 'certificate', mediaType: 'application/pdf', expectedDigest: digest, length: bytes.length,
  })
  await client.uploadContent(token, reserved, bytes)
  const grant: DocumentGrantView = (await client.issueGrant(token, 'grant', document.id, {
    grantee: { issuer: 'https://people.example.org', kind: 'human', subject: 'recipient' }, versionId: document.version.id,
  })).value
  const content: Buffer = (await client.downloadContent(token, grant.documentId, grant.versionId, digest)).value.bytes
  const state: WorkState = (await client.replayVerificationJob(token, 'replay', grant.versionId, action)).value.state

  // @ts-expect-error A grant does not supply a digest.
  await client.downloadContent(token, grant.documentId, grant.versionId)
  // @ts-expect-error Supply the bytes directly.
  await client.uploadContent(token, reserved, 'base64')
  // @ts-expect-error The key belongs to the caller.
  await client.issueGrant(token, document.id, { grantee: grant.grantee, versionId: grant.versionId })
  // @ts-expect-error Protected reads require a credential.
  await client.receivedGrants()
  // @ts-expect-error State has a closed vocabulary.
  await client.verificationJobs(token, 'available')
}

declare const error: DocumentsClientError
const code: DocumentsProblemCode | undefined = error.code
const generation: number | undefined = error.currentGeneration

const recovered: OperatorActionRequest = { expectedGeneration: 1, reasonCode: 'dependency-restored' }
const incident: OperatorActionRequest = { expectedGeneration: 1, reasonCode: 'incident', operatorReference: 'OPS-1042' }
// @ts-expect-error Incident requires an operator reference.
const missingIncidentReference: OperatorActionRequest = { expectedGeneration: 1, reasonCode: 'incident' }
// @ts-expect-error Other requires an operator reference.
const missingOtherReference: OperatorActionRequest = { expectedGeneration: 1, reasonCode: 'other' }

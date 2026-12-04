import test from 'node:test'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { Ajv2020 } from 'ajv/dist/2020.js'
import { default as formats } from 'ajv-formats'

type Schema = Record<string, unknown>
interface OpenApi {
  components: { schemas: Record<string, Schema> }
  paths: Record<string, Record<string, {
    responses: Record<string, { content: { 'application/json': { schema: Schema } } }>
  }>>
}

const readJson = (relativePath: string): unknown =>
  JSON.parse(readFileSync(new URL(relativePath, import.meta.url), 'utf8'))
const breg = readJson('../../../products/breg/generated/facility/generated/openapi.json') as OpenApi
const documents = readJson('../../../products/documents/generated/registry-documents.openapi.json') as OpenApi
const casework = readJson('../../../products/casework/generated/registry-casework.openapi.json') as OpenApi

function responseValidator(api: OpenApi, path: string, method = 'get', status = '200') {
  // OpenAPI carries its local references in components and may annotate schemas with x- fields.
  const ajv = new Ajv2020({ strictSchema: false })
  formats.default(ajv)
  ajv.addFormat('uint32', { type: 'number', validate: value => value >= 0 && value <= 0xffff_ffff })
  ajv.addFormat('uint64', { type: 'number', validate: value => value >= 0 && value < 2 ** 64 })
  return ajv.compile({
    ...api.paths[path]![method]!.responses[status]!.content['application/json'].schema,
    components: api.components,
  })
}

const proposalPath = '/v1/proposals/{proposal_id}'
const proposal = responseValidator(breg, proposalPath)
const proposalPage = responseValidator(breg, '/v1/proposals')
const proposalEdit = responseValidator(breg, `${proposalPath}/edit`, 'post')
const proposalSubmit = responseValidator(breg, `${proposalPath}/submit`, 'post')
const proposalApply = responseValidator(breg, `${proposalPath}/apply`, 'post')
// Mutation fixtures also exercise the subsequent read in task-helper tests.
const proposalCommands: Record<string, ReturnType<typeof responseValidator>[]> = {
  'proposal-draft-optional.json': [
    responseValidator(breg, '/v1/actions/correct-address/proposals', 'post', '201'),
    proposalEdit, responseValidator(breg, `${proposalPath}/rebase`, 'post'),
  ],
  'proposal-draft-attached.json': [
    proposalEdit, responseValidator(breg, `${proposalPath}/attachments/supporting-document`, 'patch'),
  ],
  'proposal-draft-revised.json': [responseValidator(breg, `${proposalPath}/revise`, 'post')],
  'proposal-submitted.json': [proposalSubmit],
  'proposal-cancelled.json': [responseValidator(breg, `${proposalPath}/cancel`, 'post')],
  'proposal-applied.json': [proposalApply],
}
const document = responseValidator(documents, '/v1/documents/{documentId}')
const documentResponses: Record<string, ReturnType<typeof responseValidator>> = {
  'document-ready.json': document,
  'document-pending.json': responseValidator(documents, '/v1/uploads/{uploadId}/content', 'put'),
  'document-policies.json': responseValidator(documents, '/v1/document-policies'),
  'document-reservation.json': responseValidator(documents, '/v1/documents', 'post', '201'),
  'document-grant.json': responseValidator(documents, '/v1/documents/{documentId}/grants', 'post', '201'),
}
const task = responseValidator(casework, '/v1/review-tasks/{taskId}')
const taskPage = responseValidator(casework, '/v1/review-tasks')
// Each Casework fixture is checked against every route whose answer the helper tests serve from it.
const caseworkResponses: Record<string, ReturnType<typeof responseValidator>[]> = {
  'casework-task-open.json': [task, responseValidator(casework, '/v1/review-tasks/next'),
    responseValidator(casework, '/v1/review-tasks/{taskId}/release', 'post')],
  'casework-task-held.json': [task,
    ...['claim', 'delegate', 'assign'].map(command => responseValidator(casework, `/v1/review-tasks/{taskId}/${command}`, 'post'))],
  'casework-task-decided.json': [task],
  'casework-task-page.json': [taskPage, responseValidator(casework, '/v1/review-tasks/holdings')],
  'casework-supervision-page.json': [responseValidator(casework, '/v1/review-tasks/supervision')],
  'casework-own-decisions.json': [responseValidator(casework, '/v1/review-tasks/own-decisions')],
  'casework-draft.json': [responseValidator(casework, '/v1/review-tasks/{taskId}/draft'),
    responseValidator(casework, '/v1/review-tasks/{taskId}/draft', 'put')],
  'casework-asked.json': [responseValidator(casework, '/v1/review-tasks/{taskId}/asks', 'post')],
  'casework-context.json': [responseValidator(casework, '/v1/review-tasks/{taskId}/context')],
}

for (const name of readdirSync(new URL('./fixtures/tasks/', import.meta.url)).filter(name => name.endsWith('.json')).sort()) {
  test(`task response fixture ${name} matches its generated OpenAPI schema`, () => {
    const validators = name.startsWith('proposal-list') ? [proposalPage] :
      name.startsWith('proposal-') ? [proposal, ...(proposalCommands[name] ?? [])] :
      name.startsWith('casework-') ? caseworkResponses[name] ?? [undefined] : [documentResponses[name]]
    const fixture = readJson(`./fixtures/tasks/${name}`)
    for (const validate of validators) {
      assert.ok(validate, `missing response schema for ${name}`)
      assert.ok(validate(fixture), JSON.stringify(validate.errors))
    }
    if (name.startsWith('proposal-')) {
      const response = fixture as { status?: string; items?: { status?: string }[] }
      for (const item of response.items ?? [response]) {
        assert.equal(typeof item.status, 'string', 'current Proposal fixtures carry the served status')
      }
    }
  })
}

test('only an authorised Proposal read can return the paired application actor fields', () => {
  const applied = readJson('./fixtures/tasks/proposal-applied.json') as { application: Record<string, unknown> }
  const disclosed = {
    ...applied,
    application: {
      ...applied.application,
      appliedAt: '2026-11-27T13:00:00Z',
      appliedBy: `hmac-sha256:${'1'.repeat(64)}`,
    },
  }
  assert.ok(proposal(disclosed), JSON.stringify(proposal.errors))
  assert.equal(proposalApply(disclosed), false)
  assert.ok(proposalApply.errors?.some(error => error.instancePath === '/application'
    && error.keyword === 'additionalProperties'))
})

test('current Proposal fixtures match the served lifecycle and link revisions', () => {
  for (const [file, status, turn, applicationState, recovery] of [
    ['draft', 'draft', 'party', undefined, undefined],
    ['submitted', 'in-review', 'official', 'awaiting-review', undefined],
    ['sent-back', 'awaiting-party', 'party', 'awaiting-review', undefined],
    ['approved', 'approved', 'official', 'pending', undefined],
    ['application-refused', 'awaiting-party', 'party', 'blocked', 'rebase'],
    ['applied', 'applied', 'nobody', 'applied', undefined],
  ]) {
    const doc = readJson(`./fixtures/tasks/proposal-${file}.json`) as {
      status: string
      turn: string
      revision: number
      effectDigest?: string
      applicationStatus?: { state: string; recovery?: string }
      links: Record<string, { availability: { observedRevision: number } }>
      attachments?: Record<string, { links: Record<string, { availability: { observedRevision: number } }> }>
    }
    assert.deepEqual([doc.status, doc.turn, doc.applicationStatus?.state, doc.applicationStatus?.recovery],
      [status, turn, applicationState, recovery], file)
    if (applicationState) assert.match(doc.effectDigest ?? '', /^sha256:[0-9a-f]{64}$/u)
    const links = [...Object.values(doc.links),
      ...Object.values(doc.attachments ?? {}).flatMap(slot => Object.values(slot.links))]
    for (const link of links) assert.equal(link.availability.observedRevision, doc.revision, file)
  }
})

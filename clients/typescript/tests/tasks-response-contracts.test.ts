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
const breg = readJson('../../../products/breg/examples/required-attachment/openapi.json') as OpenApi
const documents = readJson('../../../products/documents/generated/registry-documents.openapi.json') as OpenApi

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

const proposal = responseValidator(breg, '/v1/proposals/{proposal_id}')
const proposalPage = responseValidator(breg, '/v1/proposals')
const document = responseValidator(documents, '/v1/documents/{documentId}')
const documentResponses: Record<string, ReturnType<typeof responseValidator>> = {
  'document-ready.json': document,
  'document-pending.json': responseValidator(documents, '/v1/uploads/{uploadId}/content', 'put'),
  'document-policies.json': responseValidator(documents, '/v1/document-policies'),
  'document-reservation.json': responseValidator(documents, '/v1/documents', 'post', '201'),
  'document-grant.json': responseValidator(documents, '/v1/documents/{documentId}/grants', 'post', '201'),
}

for (const name of readdirSync(new URL('./fixtures/tasks/', import.meta.url)).filter(name => name.endsWith('.json')).sort()) {
  test(`task response fixture ${name} matches its generated OpenAPI schema`, () => {
    const validate = name.startsWith('proposal-list') ? proposalPage :
      name.startsWith('proposal-') ? proposal : documentResponses[name]
    assert.ok(validate, `missing response schema for ${name}`)
    const fixture = readJson(`./fixtures/tasks/${name}`)
    assert.ok(validate(fixture), JSON.stringify(validate.errors))
    if (name.startsWith('proposal-')) {
      const response = fixture as { status?: string; items?: { status?: string }[] }
      for (const item of response.items ?? [response]) {
        assert.equal(typeof item.status, 'string', 'current Proposal fixtures carry the served status')
      }
    }
  })
}

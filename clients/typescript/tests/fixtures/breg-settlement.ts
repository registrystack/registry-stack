import { readFileSync } from 'node:fs'

// The live update-contact-email operation differs from the project operation only
// in these request and success branches. Keep the project's command and conditions.
export function settlementSource(): string {
  const document = JSON.parse(readFileSync(new URL('../../../../products/breg/generated/minimal/generated/openapi.json', import.meta.url), 'utf8'))
  const invoke = document.paths['/v1/actions/update-contact-email'].post
  const branches = invoke.requestBody.content['application/json'].schema.oneOf
  branches.splice(2, 0, {
    additionalProperties: false,
    description: 'Settle the original command under the same caller and key. Recover its receipt or permanently prevent that command, without invoking it.',
    properties: { settleReceipt: branches[0] },
    required: ['settleReceipt'],
    type: 'object',
  })
  const success = invoke.responses[200]
  success.description = 'Immediate action receipt or confirmed prevention on settleReceipt'
  const response = success.content['application/json']
  response.schema = { oneOf: [response.schema, {
    additionalProperties: false, properties: { settlement: { const: 'prevented' } }, required: ['settlement'], type: 'object',
  }] }
  return JSON.stringify(document)
}

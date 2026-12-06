import assert from 'node:assert/strict'
import { test } from 'node:test'
import { callPage } from './browser-request.mjs'

const page = { evaluate: (fn, args) => fn(args) }

test('Casework claims are bodyless POSTs with a revision and idempotency key', async t => {
  const url = 'https://127.0.0.1/casework/v1/review-tasks/task/claim?accessProfile=staff'
  const fetch = t.mock.method(globalThis, 'fetch', async (path, options) => {
    const request = new Request(path, options)
    return Response.json({}, { status: request.method === 'POST' && !await request.text() ? 200 : 400 })
  })

  const result = await callPage(page, url, { method: 'POST', match: '"7"' })

  assert.equal(result.status, 200)
  const [path, options] = fetch.mock.calls[0].arguments
  const request = new Request(path, options)
  assert.equal(request.headers.get('content-type'), null)
  assert.equal(request.headers.get('if-match'), '"7"')
  assert.match(request.headers.get('idempotency-key'), /^[0-9a-f-]{36}$/u)
  assert.equal(request.headers.get('registry-client'), 'page')
})

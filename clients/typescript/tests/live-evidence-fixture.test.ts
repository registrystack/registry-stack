import assert from 'node:assert/strict'
import { IncomingMessage, ServerResponse } from 'node:http'
import { Socket } from 'node:net'
import test from 'node:test'
import { RegistryError, Transport } from '../core.ts'
import { Client as EvidenceClient } from '../generated/evidence.ts'
import { createEvidenceDefinitionsFixture } from './live/fixtures.ts'

test('the Evidence definitions fixture returns a recognized problem when called anonymously', async t => {
  const baseUrl = 'https://evidence.example.test'
  const { server } = createEvidenceDefinitionsFixture(baseUrl)
  let fixtureResponse: Response | undefined
  const client = new EvidenceClient(new Transport({
    baseUrl,
    fetch: async (url, init) => {
      const request = new IncomingMessage(new Socket())
      request.method = init?.method
      request.url = new URL(String(url)).pathname
      assert.equal(new Headers(init?.headers).get('authorization'), null)
      const response = new ServerResponse(request)
      const writeHead = t.mock.method(response, 'writeHead', () => response)
      const end = t.mock.method(response, 'end', () => response)
      assert.equal(server.emit('request', request, response), true)
      assert.equal(writeHead.mock.callCount(), 1)
      assert.equal(end.mock.callCount(), 1)

      const [status, rawHeaders] = writeHead.mock.calls[0]!.arguments
      const headers = new Headers(rawHeaders as Record<string, string>)
      const [body] = end.mock.calls[0]!.arguments
      fixtureResponse = new Response(String(body), { status, headers })
      return fixtureResponse.clone()
    },
  }))

  const rejection = await client.call('listEvidenceDefinitions').catch((error: unknown) => error)
  assert.ok(fixtureResponse)
  assert.equal(fixtureResponse.status, 401)
  assert.equal(fixtureResponse.headers.get('content-type'), 'application/problem+json')
  assert.equal(fixtureResponse.headers.get('registry-posture'), 'development')
  const problem = await fixtureResponse.json()
  assert.equal(problem.detail, 'bearer access token validation failed')
  assert.match(problem.traceId, /^(?!0{32}$)[0-9a-f]{32}$/)
  const traceparent = fixtureResponse.headers.get('traceparent') ?? ''
  assert.match(traceparent, /^00-(?!0{32}-)[0-9a-f]{32}-(?!0{16}-)[0-9a-f]{16}-[0-9a-f]{2}$/)
  assert.equal(traceparent.split('-')[1], problem.traceId)
  assert.ok(rejection instanceof RegistryError)
  assert.equal(rejection.status, 401)
  assert.equal(rejection.code, 'auth.invalid-credential')
})

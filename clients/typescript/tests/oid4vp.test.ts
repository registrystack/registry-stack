import assert from 'node:assert/strict'
import test from 'node:test'
import { RegistryError, Transport } from '../core.ts'
import { Client } from '../generated/evidence-oid4vp.ts'

test('OID4VP acquires a fresh bearer only for protected operations', async () => {
  const reference = 'session-fixture'
  const expiresAt = '2026-01-01T00:00:00Z'
  const session = { reference, expiresAt, requestUri: 'https://verifier.example/req', walletInvocation: 'openid4vp://authorize' }
  const principal = { issuer: 'https://issuer.example', subject: 'fixture' }
  let acquired = 0
  const client = new Client(new Transport({
    baseUrl: 'https://verifier.example',
    token: () => 'fixture-bearer-' + ++acquired,
    fetch: async (url, init) => {
      const path = new URL(String(url)).pathname
      const headers = new Headers(init?.headers)
      if (path.startsWith('/v1/sessions') || path === '/v1/presentations/read') {
        assert.equal(headers.get('authorization'), 'Bearer fixture-bearer-' + acquired)
        assert.equal(headers.has('idempotency-key'), false)
      } else {
        assert.equal(headers.has('authorization'), false)
        assert.equal(init?.credentials, 'omit')
      }
      switch (path) {
        case '/v1/sessions':
          assert.deepEqual(JSON.parse(String(init?.body)), { policy: 'licence' })
          return Response.json(session, { status: 201 })
        case '/v1/sessions/' + reference:
          return Response.json({ status: 'pending', policy: 'licence', expiresAt })
        case '/v1/presentations/read':
          assert.deepEqual(JSON.parse(String(init?.body)), { principal, reference })
          return Response.json({ presentation: {}, context: {
            nonce: 'fixture', clientId: 'fixture', responseUri: 'https://verifier.example/response',
            responseKeyThumbprint: 'fixture', policyId: 'licence', createdBy: principal, receivedAt: expiresAt,
          } })
        case '/.well-known/did.json':
          return Response.json({ '@context': [], id: 'did:web:verifier.example', authentication: [],
            assertionMethod: [], verificationMethod: [{ id: 'fixture', controller: 'fixture',
              publicKeyMultibase: 'zfixture', type: 'Ed25519VerificationKey2020' }] })
        case '/v1/jwks':
          return Response.json({ keys: [{ alg: 'EdDSA', crv: 'Ed25519', kid: 'fixture', kty: 'OKP', use: 'sig', x: 'fixture' }] })
        case '/v1/requests/req':
          return new Response('fixture.jwt', { headers: { 'content-type': 'application/oauth-authz-req+jwt' } })
        case '/v1/responses/req':
          assert.equal(init?.body, 'state=fixture&error=access_denied')
          assert.equal(headers.get('content-type'), 'application/x-www-form-urlencoded')
          return Response.json({})
        case '/health': return Response.json({ status: 'ok' })
        case '/ready': return Response.json({ status: 'ready', posture: 'development', developmentSettings: [] })
        default: assert.fail('Unexpected route ' + path)
      }
    },
  }))

  assert.deepEqual((await client.call('createPresentationSession', { body: { policy: 'licence' } })).data, session)
  assert.equal((await client.call('readSessionStatus', { path: { sessionReference: reference } })).data.status, 'pending')
  assert.deepEqual((await client.call('readPresentation', { body: { reference, principal } })).data.presentation, {})
  assert.equal((await client.call('getDidDocument')).data.id, 'did:web:verifier.example')
  assert.equal((await client.call('getVerifierKeys')).data.keys[0]?.kid, 'fixture')
  assert.equal((await client.call('fetchRequestObject', { path: { requestId: 'req' } })).data.text, 'fixture.jwt')
  assert.deepEqual((await client.call('receiveWalletResponse', {
    path: { requestId: 'req' }, body: 'state=fixture&error=access_denied',
  })).data, {})
  assert.equal((await client.call('health')).data.status, 'ok')
  assert.equal((await client.call('readiness')).data.status, 'ready')
  assert.equal(acquired, 3)
})

test('OID4VP returns request-object problem details on RegistryError', async () => {
  const problem = { type: 'about:blank', title: 'Not found', status: 404 }
  const client = new Client(new Transport({
    baseUrl: 'https://verifier.example',
    fetch: async () => Response.json(problem, { status: 404, headers: { 'content-type': 'application/problem+json' } }),
  }))
  await assert.rejects(client.call('fetchRequestObject', { path: { requestId: 'missing' } }),
    (error: unknown) => error instanceof RegistryError && error.status === 404 && error.problem?.title === problem.title)
})

test('OID4VP exposes wallet OAuth errors and the consumed wallet error category', async () => {
  let status = 400
  let payload: Record<string, unknown> = { error: 'invalid_request' }
  let media = 'application/json'
  const client = new Client(new Transport({
    baseUrl: 'https://verifier.example',
    fetch: async () => Response.json(payload, { status, headers: { 'content-type': media } }),
  }))
  for (status of [400, 429, 503]) {
    payload = { error: status === 400 ? 'invalid_request' : 'temporarily_unavailable' }
    await assert.rejects(client.call('receiveWalletResponse', {
      path: { requestId: 'req' }, body: 'state=fixture',
    }), (error: unknown) => error instanceof RegistryError && error.status === status
      && error.kind === (status === 503 ? 'unreachable' : 'refused') && error.oauthError === payload.error)
  }
  for (status of [400, 429, 503]) {
    payload = { error: status === 400 ? 'invalid_request' : 'temporarily_unavailable', failedCheck: 'rate-limit' }
    await assert.rejects(client.call('receiveWalletResponse', {
      path: { requestId: 'req' }, body: 'state=fixture',
    }), (error: unknown) => error instanceof RegistryError
      && error.oauthError === (status === 429 ? payload.error : undefined))
  }
  status = 429
  payload = { error: 'unknown_error' }
  await assert.rejects(client.call('receiveWalletResponse', {
    path: { requestId: 'req' }, body: 'state=fixture',
  }), (error: unknown) => error instanceof RegistryError && error.kind === 'unexpected' && error.oauthError === undefined)

  status = 422
  media = 'application/problem+json'
  payload = { type: 'about:blank', title: 'Wallet error', status, category: 'access_denied' }
  await assert.rejects(client.call('readPresentation', {
    body: { reference: 'session-fixture', principal: { issuer: 'https://issuer.example', subject: 'fixture' } },
  }), (error: unknown) => error instanceof RegistryError && error.kind === 'refused'
    && error.problem?.category === 'access_denied')
})

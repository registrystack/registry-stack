import assert from 'node:assert/strict'
import { createPrivateKey, randomUUID, sign } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { pathToFileURL } from 'node:url'

const issuer = 'https://identity.reference.test:9443'
const app = 'https://127.0.0.1:8443'
const resource = 'urn:registry:service:register-business:functions'
const scope = 'function:coordinator-check'
export const coordinatorId = 'reference-coordinator-functions'
export const machineOnlyFunction = 'machine-only-check'
export const machineOnlyScope = 'function:' + machineOnlyFunction
const assertionType = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
const part = value => Buffer.from(JSON.stringify(value)).toString('base64url')

async function token(clientId, path, requestedScope = scope) {
  const jwk = JSON.parse(await readFile(path, 'utf8'))
  const iat = Math.floor(Date.now() / 1000)
  const header = part({ alg: 'ES256', typ: 'JWT', kid: jwk.kid })
  const payload = part({ iss: clientId, sub: clientId, aud: issuer, iat, exp: iat + 60, jti: randomUUID() })
  const input = header + '.' + payload
  const signingKey = createPrivateKey({ key: jwk, format: 'jwk' })
  const signature = sign('sha256', Buffer.from(input), { key: signingKey, dsaEncoding: 'ieee-p1363' })
  const response = await fetch(issuer + '/oauth2/token', {
    method: 'POST', signal: AbortSignal.timeout(5000), redirect: 'error',
    body: new URLSearchParams({
      grant_type: 'client_credentials', client_id: clientId, resource, scope: requestedScope,
      client_assertion_type: assertionType, client_assertion: input + '.' + signature.toString('base64url'),
    }),
  })
  assert.equal(response.status, 200, 'ThunderID must issue the function resource token for ' + clientId)
  const reply = await response.json()
  assert.ok(typeof reply.access_token === 'string' && reply.access_token.length > 0, 'ThunderID must supply an access token')
  return reply.access_token
}

export async function checkMachineDoor(coordinatorToken, unlistedToken, defaultCallerToken, request = fetch) {
  const call = (id, accessToken, headers) => request(app + '/api/machine/functions/' + id, {
    method: 'POST', redirect: 'error', signal: AbortSignal.timeout(5000), body: '{}',
    headers: { ...headers, authorization: 'Bearer ' + accessToken, 'content-type': 'application/json' },
  })
  const runHeaders = () => ({
    'idempotency-key': randomUUID(), 'registry-run-id': randomUUID(),
    'registry-run-step': 'call', 'registry-run-attempt': '1', 'registry-run-timeout': '1500',
  })
  const page = await call('register-business', coordinatorToken, runHeaders())
  assert.equal(page.status, 404, 'Session must treat a page-only function as not found at the machine door')
  assert.equal((await page.json()).code, 'session.not-found', 'Session must name the missing machine route')
  const wrongScope = await call('coordinator-check', unlistedToken, runHeaders())
  assert.equal(wrongScope.status, 401, 'Session must refuse a listed Coordinator whose token lacks the function scope')
  assert.equal((await wrongScope.json()).code, 'session.refused', 'Session must name the scope refusal')
  const unlisted = await call(machineOnlyFunction, unlistedToken, runHeaders())
  assert.equal(unlisted.status, 401, 'Session must refuse a correctly scoped Coordinator client absent from the function callers')
  assert.equal((await unlisted.json()).code, 'session.refused', 'Session must name the membership refusal')
  const write = await call(machineOnlyFunction, defaultCallerToken)
  assert.equal(write.status, 400, 'Session must refuse a machine write without an idempotency key')
  const problem = await write.json()
  assert.ok(problem.code === 'session.refused' && /idempotency-key/iu.test(problem.detail), 'Session must name the missing idempotency key')
  const allowed = await call(machineOnlyFunction, defaultCallerToken, { 'idempotency-key': randomUUID() })
  assert.equal(allowed.status, 204, 'The binding must see the verified default machine client ID')
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const coordinatorKey = '/run/proof/coordinator.jwk'
  const coordinator = await token(coordinatorId, coordinatorKey)
  const unlisted = await token(coordinatorId, coordinatorKey, machineOnlyScope)
  for (const [accessToken, expectedScope] of [[coordinator, scope], [unlisted, machineOnlyScope]]) {
    const claims = JSON.parse(Buffer.from(accessToken.split('.')[1], 'base64url'))
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud]
    assert.ok(audiences.length === 1 && audiences[0] === resource
      && claims.client_id === coordinatorId && claims.registry_actor_kind === 'service'
      && claims.scope === expectedScope,
    'ThunderID must issue each proof token with the functions audience, Coordinator ID and just the requested scope')
  }
  const defaultCaller = await token('register-business-functions-caller', '/run/proof/default-caller.jwk', machineOnlyScope)
  await checkMachineDoor(coordinator, unlisted, defaultCaller)
  console.log('Session hid the page-only route and refused the wrong scope, the unlisted Coordinator and the write without a key.')
}

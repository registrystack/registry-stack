import assert from 'node:assert/strict'
import { createPrivateKey, randomUUID, sign } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import {
  claimServiceClient, claimServiceProfile, claimServiceScope, proofReaderClient, proofReaderScope,
} from './claim-config.mjs'

const issuer = 'https://identity.reference.test:9443'
const audience = 'urn:example:business-register'
const breg = 'http://127.0.0.1:8100/v1'
const fixture = '/run/claim-authorization'
const base64url = value => Buffer.from(JSON.stringify(value)).toString('base64url')
const readFixture = async file => JSON.parse(await readFile(fixture + '/' + file, 'utf8'))
const send = (url, options) => fetch(url, { ...options, redirect: 'error', signal: AbortSignal.timeout(10_000) })

async function serviceToken(client, scope, file) {
  const jwk = await readFixture(file)
  assert.ok(jwk.kty === 'EC' && jwk.crv === 'P-256' && jwk.alg === 'ES256' && jwk.kid)
  const now = Math.floor(Date.now() / 1000)
  const assertion = base64url({ alg: 'ES256', kid: jwk.kid, typ: 'JWT' }) + '.' +
    base64url({ iss: client, sub: client, aud: issuer, iat: now, exp: now + 60, jti: randomUUID() })
  const signature = sign('sha256', Buffer.from(assertion), {
    key: createPrivateKey({ key: jwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363',
  }).toString('base64url')
  const response = await send(issuer + '/oauth2/token', {
    method: 'POST',
    body: new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: client,
      client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      client_assertion: assertion + '.' + signature,
      resource: audience,
      scope,
    }),
  })
  assert.equal(response.status, 200)
  const { access_token: token, token_type: kind } = await response.json()
  assert.ok(kind === 'Bearer' && typeof token === 'string' && token.split('.').length === 3)
  const claims = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'))
  assert.ok(claims.client_id === client && claims.registry_actor_kind === 'service' && claims.scope === scope,
    'issuer must return a service token for the fixture client with exactly its requested scope')
  return token
}

const readRoute = '/records/businesses/'
const lookupRoute = '/records/businesses:lookup'
function callRecord(path, profile, token, body) {
  const headers = { Authorization: 'Bearer ' + token }
  if (body) headers['Content-Type'] = 'application/json'
  return send(breg + path + '?accessProfile=' + profile, {
    method: body ? 'POST' : 'GET', headers, body: JSON.stringify(body),
  })
}

async function refused(response) {
  assert.equal(response.status, 403)
  assert.ok((await response.json()).code === 'profile.not-authorized')
}

let phase = 'load the registered target'
try {
  const { recordId, registrationNumber } = await readFixture('target.json')
  assert.ok(typeof registrationNumber === 'string' && registrationNumber.startsWith('CLAIM-'))
  assert.ok(typeof recordId === 'string' && /^[0-9a-f-]{36}$/u.test(recordId))
  const lookup = { selector: 'registration-number', values: { registrationNumber } }
  phase = 'issue the comparison service token'
  const reader = await serviceToken(proofReaderClient, proofReaderScope, 'proof-reader.jwk')
  phase = 'prove the comparison service can use its own Lookup grant'
  const visible = await callRecord(lookupRoute, proofReaderClient, reader, lookup)
  assert.equal(visible.status, 200)
  assert.ok((await visible.json()).data.recordId === recordId)
  phase = 'refuse the comparison service on the claim profile'
  await refused(await callRecord(lookupRoute, claimServiceProfile, reader, lookup))
  phase = 'issue the dedicated claim token'
  const claim = await serviceToken(claimServiceClient, claimServiceScope, 'claim-service.jwk')
  phase = 'prove the issued claim token can use its Lookup grant'
  const claimLookup = await callRecord(lookupRoute, claimServiceProfile, claim, lookup)
  assert.equal(claimLookup.status, 200)
  assert.ok((await claimLookup.json()).data.recordId === recordId)
  phase = 'refuse Get outside the claim grants'
  await refused(await callRecord(readRoute + recordId, claimServiceProfile, claim))
  console.log('BReg claim service authorization proof passed.')
} catch (error) {
  // Do not surface request diagnostics, which can include credentials.
  const status = Number.isInteger(error?.actual) ? ' (received HTTP ' + error.actual + ')' : ''
  console.error('BReg claim service authorization proof failed during ' + phase + status + '.')
  process.exitCode = 1
}

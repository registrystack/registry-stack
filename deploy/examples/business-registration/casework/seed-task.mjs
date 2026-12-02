import { createPrivateKey, randomUUID, sign } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { isAbsolute } from 'node:path'

const issuer = 'https://identity.reference.test:9443'
const client = 'casework-fixture-requester'
const audience = 'urn:example:standalone-decision'
const casework = 'http://127.0.0.1:8500/v1/review-requests?accessProfile=requester'

// Keep this submission aligned with standalone-decision/dev-journeys.yaml.
const reference = 'synthetic-batch-0042'
const submission = {
  policy: { id: 'decision' },
  subject: {
    source: 'standalone',
    type: 'batch',
    id: reference,
    version: '1',
    digest: 'sha256:54cb59dbbbc61ee50ade6b89a3e961156b6a2ff1a584b485ede786b1becfc7c3',
  },
  requesterReference: reference,
  context: {
    mode: 'submitted',
    snapshot: { summary: 'Confirm the prepared synthetic batch', reference },
  },
}

function base64urlJson(value) {
  return Buffer.from(JSON.stringify(value)).toString('base64url')
}

let stage = 'load the synthetic producer JWK'
let status
try {
  const [path, ...extra] = process.argv.slice(2)
  if (!path || !isAbsolute(path) || extra.length > 0) throw new Error()
  const jwk = JSON.parse(await readFile(path, 'utf8'))
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || (jwk.alg ?? 'ES256') !== 'ES256'
    || typeof jwk.kid !== 'string' || !jwk.kid) throw new Error()

  stage = 'request an access token for the Casework audience'
  const now = Math.floor(Date.now() / 1000)
  const header = base64urlJson({ alg: 'ES256', kid: jwk.kid, typ: 'JWT' })
  const claims = base64urlJson({ iss: client, sub: client, aud: issuer, iat: now, exp: now + 60, jti: randomUUID() })
  const signedInput = header + '.' + claims
  const signature = sign('sha256', Buffer.from(signedInput), {
    key: createPrivateKey({ key: jwk, format: 'jwk' }),
    dsaEncoding: 'ieee-p1363',
  }).toString('base64url')
  const tokenResponse = await fetch(issuer + '/oauth2/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: client,
      client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      client_assertion: signedInput + '.' + signature,
      resource: audience,
      scope: 'casework:request',
    }),
    redirect: 'error',
    signal: AbortSignal.timeout(10_000),
  })
  status = tokenResponse.status
  if (status !== 200) throw new Error()
  const token = await tokenResponse.json()
  if (token.token_type !== 'Bearer' || typeof token.access_token !== 'string' || !token.access_token) throw new Error()

  stage = 'submit the synthetic Casework review request'
  status = undefined
  const response = await fetch(casework, {
    method: 'POST',
    headers: {
      Authorization: 'Bearer ' + token.access_token,
      'Content-Type': 'application/json',
      'Idempotency-Key': 'request-a-decision',
    },
    body: JSON.stringify(submission),
    redirect: 'error',
    signal: AbortSignal.timeout(10_000),
  })
  status = response.status
  if (status !== 201) throw new Error()
  const { requestId } = await response.json()
  if (typeof requestId !== 'string' || !/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(requestId)) {
    throw new Error()
  }
  console.log(JSON.stringify({ requestId }))
} catch {
  console.error('Could not ' + stage + (status === undefined ? '.' : ' (HTTP ' + status + ').'))
  process.exitCode = 1
}

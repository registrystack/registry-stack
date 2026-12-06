// Disposable OIDC code provider for two synthetic people. ThunderID performs
// the actual product-token exchange against this provider's signed ID token.
import { createHash, generateKeyPairSync, randomUUID, sign } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:https'
import { claimantIssuer, claimantPageClient } from './claim-config.mjs'

const callback = 'https://127.0.0.1:8443/session/callback'
const secret = readFileSync('/inputs/client-secret', 'utf8')
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
const header = { alg: 'RS256', kid: 'claim-fixture', typ: 'JWT' }
const jwks = { keys: [{ ...publicKey.export({ format: 'jwk' }), alg: header.alg, kid: header.kid, use: 'sig' }] }
const pending = new Map()
const codes = new Map()
const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url')
const json = (res, status, value) => res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' }).end(JSON.stringify(value))

const server = createServer({
  key: readFileSync('/inputs/provider.key'), cert: readFileSync('/inputs/provider.crt'),
}, async (req, res) => {
  try {
    const url = new URL(req.url, claimantIssuer)
    if (req.method === 'GET' && url.pathname === '/jwks') return json(res, 200, jwks)
    if (req.method === 'GET' && url.pathname === '/authorize') {
      const query = url.searchParams
      if (query.get('redirect_uri') !== callback || query.get('client_id') !== claimantPageClient ||
          query.get('response_type') !== 'code' || query.get('code_challenge_method') !== 'S256' ||
          !query.get('code_challenge') || !query.get('state') || !query.get('nonce') || pending.size >= 100) {
        return json(res, 400, { error: 'invalid_request' })
      }
      const flow = randomUUID()
      pending.set(flow, query)
      return res.writeHead(200, { 'content-type': 'text/html', 'cache-control': 'no-store' })
        .end(`<!doctype html><title>Synthetic claimant sign-in</title><form method="post" action="/approve"><input type="hidden" name="flow" value="${flow}"><button name="person" value="one">Claimant one</button><button name="person" value="two">Claimant two</button></form>`)
    }
    if (req.method === 'POST' && ['/approve', '/token'].includes(url.pathname)) {
      let body = ''
      for await (const chunk of req) {
        body += chunk
        if (body.length > 8192) return json(res, 413, { error: 'invalid_request' })
      }
      const params = new URLSearchParams(body)
      if (url.pathname === '/approve') {
        const flow = params.get('flow')
        const query = pending.get(flow)
        const person = params.get('person')
        if (!query || !['one', 'two'].includes(person) || codes.size >= 100) return json(res, 400, { error: 'invalid_request' })
        pending.delete(flow)
        const code = randomUUID()
        codes.set(code, { query, person, expires: Date.now() + 60_000 })
        const redirect = new URL(callback)
        redirect.search = new URLSearchParams({ code, state: query.get('state'), iss: claimantIssuer })
        return res.writeHead(303, { location: redirect.href }).end()
      }
      const basic = 'Basic ' + Buffer.from(claimantPageClient + ':' + secret).toString('base64')
      const authenticated = req.headers.authorization === basic ||
        (params.get('client_id') === claimantPageClient && params.get('client_secret') === secret)
      const code = params.get('code')
      const grant = codes.get(code)
      if (!authenticated || params.get('grant_type') !== 'authorization_code' || params.get('redirect_uri') !== callback ||
          !grant || Date.now() >= grant.expires ||
          createHash('sha256').update(params.get('code_verifier') ?? '').digest('base64url') !== grant.query.get('code_challenge')) {
        return json(res, 400, { error: 'invalid_grant' })
      }
      codes.delete(code)
      const iat = Math.floor(Date.now() / 1000)
      const claims = {
        iss: claimantIssuer, aud: claimantPageClient, sub: 'synthetic-claimant-' + grant.person,
        iat, exp: iat + 180, nonce: grant.query.get('nonce'), jti: randomUUID(),
      }
      const input = encode(header) + '.' + encode(claims)
      return json(res, 200, { id_token: input + '.' + sign('sha256', Buffer.from(input), privateKey).toString('base64url') })
    }
    return json(res, 404, { error: 'not_found' })
  } catch {
    if (!res.headersSent) json(res, 500, { error: 'server_error' })
    else res.destroy()
  }
})
server.listen(9543, '0.0.0.0')

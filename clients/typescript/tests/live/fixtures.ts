import { createHash, generateKeyPairSync, randomBytes, sign as cryptoSign, type KeyObject } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { extname, normalize, resolve } from 'node:path'

function base64url(bytes: Uint8Array | string): string {
  return Buffer.from(bytes).toString('base64url')
}

function readBody(request: IncomingMessage, maxBytes = 1024 * 1024): Promise<Buffer> {
  return new Promise((resolveBody, rejectBody) => {
    const chunks: Buffer[] = []
    let total = 0
    request.on('data', (chunk: Buffer) => {
      total += chunk.length
      if (total > maxBytes) {
        request.destroy()
        rejectBody(new Error('Fixture request body exceeded limit'))
        return
      }
      chunks.push(chunk)
    })
    request.on('end', () => resolveBody(Buffer.concat(chunks)))
    request.on('error', rejectBody)
  })
}

function sendJson(response: ServerResponse, status: number, payload: unknown, headers: Record<string, string> = {}): void {
  const bytes = Buffer.from(JSON.stringify(payload))
  response.writeHead(status, {
    'content-type': 'application/json',
    'content-length': String(bytes.length),
    ...headers,
  })
  response.end(bytes)
}

async function listen(server: Server): Promise<string> {
  await new Promise<void>((resolveListen, rejectListen) => {
    server.once('error', rejectListen)
    server.listen(0, '127.0.0.1', () => resolveListen())
  })
  const address = server.address() as AddressInfo
  return `http://127.0.0.1:${address.port}`
}

async function closeServer(server: Server, timeoutMs = 5_000): Promise<void> {
  if (!server.listening) return
  await new Promise<void>((resolveClose, rejectClose) => {
    let settled = false
    const finish = (error?: Error) => {
      if (settled) return
      settled = true
      clearTimeout(graceTimer)
      clearTimeout(hardTimer)
      if (error) rejectClose(error)
      else resolveClose()
    }
    const graceTimer = setTimeout(() => {
      server.closeAllConnections?.()
    }, Math.max(50, Math.floor(timeoutMs / 2)))
    const hardTimer = setTimeout(() => {
      finish(new Error(`HTTP fixture listener did not close within ${timeoutMs}ms`))
    }, timeoutMs)
    server.close(error => finish(error))
    server.closeIdleConnections?.()
  })
}

export interface LocalIssuer {
  readonly origin: string
  readonly jwksUri: string
  readonly tokenEndpoint: string
  readonly authorizeEndpoint: string
  readonly revocationEndpoint: string
  readonly endSessionEndpoint: string
  registerSessionClient(clientId: string, clientSecret: string, redirectUri: string): void
  registerResourceToken(resource: string, bearerToken: string): void
  mintEs256Token(claims: Record<string, unknown>, typ?: string): string
  mintEd25519Token(claims: Record<string, unknown>, typ?: string): string
  close(): Promise<void>
}

interface AuthCodeRecord {
  readonly clientId: string
  readonly redirectUri: string
  readonly nonce: string
  readonly codeChallenge: string
  readonly resource: string
  readonly subject: string
}

/**
 * Loopback OIDC/OAuth2 fixture server for live tests. Issues ES256 and Ed25519
 * tokens for standalone binaries (`evidence-oid4vp`, `evidence-oid4vci`,
 * `registry-mcp`) and serves the OIDC authorization-code + PKCE flow for
 * `registry-session`, handing back the real `rstack dev` bearer token matching
 * each requested product audience.
 */
export async function startLocalIssuer(): Promise<LocalIssuer> {
  const es256 = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const ed25519 = generateKeyPairSync('ed25519')
  const es256Public = es256.publicKey.export({ format: 'jwk' }) as Record<string, unknown>
  const ed25519Public = ed25519.publicKey.export({ format: 'jwk' }) as Record<string, unknown>
  const es256Kid = 'live-es256-1'
  const ed25519Kid = 'live-ed25519-1'
  const jwks = {
    keys: [
      { ...es256Public, kid: es256Kid, alg: 'ES256', use: 'sig' },
      { ...ed25519Public, kid: ed25519Kid, alg: 'EdDSA', use: 'sig' },
    ],
  }

  const sessionClients = new Map<string, { secret: string; redirectUri: string }>()
  const resourceTokens = new Map<string, string>()
  const authCodes = new Map<string, AuthCodeRecord>()

  function signJwt(key: KeyObject, alg: 'ES256' | 'EdDSA', kid: string, claims: Record<string, unknown>, typ: string): string {
    const header = { alg, typ, kid }
    const signingInput = `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(claims))}`
    const signature = alg === 'ES256'
      ? cryptoSign('sha256', Buffer.from(signingInput), { key, dsaEncoding: 'ieee-p1363' })
      : cryptoSign(null, Buffer.from(signingInput), key)
    return `${signingInput}.${base64url(signature)}`
  }

  let origin = ''
  const server = createServer(async (request, response) => {
    try {
      const url = new URL(request.url ?? '/', origin)
      if (request.method === 'GET' && url.pathname === '/jwks') {
        sendJson(response, 200, jwks)
        return
      }
      if (request.method === 'GET' && url.pathname === '/.well-known/openid-configuration') {
        sendJson(response, 200, {
          issuer: origin,
          authorization_endpoint: `${origin}/authorize`,
          token_endpoint: `${origin}/token`,
          revocation_endpoint: `${origin}/revoke`,
          end_session_endpoint: `${origin}/logout`,
          jwks_uri: `${origin}/jwks`,
          response_types_supported: ['code'],
          subject_types_supported: ['public'],
          id_token_signing_alg_values_supported: ['EdDSA', 'ES256'],
        })
        return
      }
      if (request.method === 'GET' && url.pathname === '/authorize') {
        const clientId = url.searchParams.get('client_id') ?? ''
        const redirectUri = url.searchParams.get('redirect_uri') ?? ''
        const state = url.searchParams.get('state') ?? ''
        const nonce = url.searchParams.get('nonce') ?? ''
        const codeChallenge = url.searchParams.get('code_challenge') ?? ''
        const resource = url.searchParams.get('resource') ?? ''
        const registered = sessionClients.get(clientId)
        if (!registered || registered.redirectUri !== redirectUri || !state || !codeChallenge) {
          sendJson(response, 400, { error: 'invalid_request' })
          return
        }
        const code = randomBytes(24).toString('base64url')
        authCodes.set(code, {
          clientId,
          redirectUri,
          nonce,
          codeChallenge,
          resource,
          subject: 'live-browser-staff',
        })
        const destination = new URL(redirectUri)
        destination.searchParams.set('code', code)
        destination.searchParams.set('state', state)
        destination.searchParams.set('iss', origin)
        response.writeHead(302, { location: destination.href })
        response.end()
        return
      }
      if (request.method === 'POST' && url.pathname === '/token') {
        const form = new URLSearchParams((await readBody(request)).toString('utf8'))
        const grantType = form.get('grant_type')
        const now = Math.floor(Date.now() / 1000)

        if (grantType === 'authorization_code') {
          const clientId = form.get('client_id') ?? ''
          const clientSecret = form.get('client_secret') ?? ''
          const code = form.get('code') ?? ''
          const redirectUri = form.get('redirect_uri') ?? ''
          const codeVerifier = form.get('code_verifier') ?? ''
          const registered = sessionClients.get(clientId)
          const pending = authCodes.get(code)
          authCodes.delete(code)
          if (!registered || registered.secret !== clientSecret || !pending
            || pending.clientId !== clientId || pending.redirectUri !== redirectUri) {
            sendJson(response, 400, { error: 'invalid_grant' })
            return
          }
          const challenge = createHash('sha256').update(codeVerifier).digest('base64url')
          if (challenge !== pending.codeChallenge) {
            sendJson(response, 400, { error: 'invalid_grant' })
            return
          }
          const requestedResource = form.get('resource') ?? pending.resource
          const accessToken = resourceTokens.get(requestedResource) ?? signJwt(
            ed25519.privateKey, 'EdDSA', ed25519Kid,
            {
              iss: origin,
              sub: pending.subject,
              aud: requestedResource,
              client_id: clientId,
              iat: now,
              exp: now + 600,
              jti: randomBytes(16).toString('hex'),
              registry_posture: 'development',
            },
            'at+jwt',
          )
          const idToken = signJwt(
            ed25519.privateKey, 'EdDSA', ed25519Kid,
            {
              iss: origin,
              sub: pending.subject,
              aud: clientId,
              azp: clientId,
              iat: now,
              exp: now + 300,
              nonce: pending.nonce,
              name: 'Live Browser Staff',
              email: 'staff@example.test',
              email_verified: true,
              registry_posture: 'development',
            },
            'JWT',
          )
          sendJson(response, 200, {
            access_token: accessToken,
            token_type: 'Bearer',
            expires_in: 600,
            id_token: idToken,
            refresh_token: randomBytes(24).toString('base64url'),
          })
          return
        }

        if (grantType === 'client_credentials') {
          const resource = form.get('resource') ?? 'urn:example:oid4vci-evidence'
          const scope = form.get('scope') ?? 'evidence:request'
          const accessToken = signJwt(
            es256.privateKey, 'ES256', es256Kid,
            {
              iss: origin,
              sub: 'evidence-oid4vci',
              aud: resource,
              azp: 'evidence-oid4vci',
              client_id: 'evidence-oid4vci',
              scope,
              iat: now,
              exp: now + 300,
              jti: randomBytes(16).toString('hex'),
              registry_posture: 'development',
            },
            'at+jwt',
          )
          sendJson(response, 200, {
            access_token: accessToken,
            token_type: 'Bearer',
            expires_in: 300,
          })
          return
        }

        sendJson(response, 400, { error: 'unsupported_grant_type' })
        return
      }
      if (request.method === 'POST' && url.pathname === '/revoke') {
        await readBody(request)
        response.writeHead(200)
        response.end()
        return
      }
      if (request.method === 'GET' && url.pathname === '/logout') {
        const postLogout = url.searchParams.get('post_logout_redirect_uri')
        if (postLogout) {
          response.writeHead(302, { location: postLogout })
          response.end()
          return
        }
        response.writeHead(200)
        response.end('Signed out')
        return
      }
      sendJson(response, 404, { error: 'not_found' })
    } catch {
      sendJson(response, 500, { error: 'server_error' })
    }
  })

  origin = await listen(server)
  return {
    origin,
    jwksUri: `${origin}/jwks`,
    tokenEndpoint: `${origin}/token`,
    authorizeEndpoint: `${origin}/authorize`,
    revocationEndpoint: `${origin}/revoke`,
    endSessionEndpoint: `${origin}/logout`,
    registerSessionClient(clientId, clientSecret, redirectUri) {
      sessionClients.set(clientId, { secret: clientSecret, redirectUri })
    },
    registerResourceToken(resource, bearerToken) {
      resourceTokens.set(resource, bearerToken)
    },
    mintEs256Token(claims, typ = 'at+jwt') {
      return signJwt(es256.privateKey, 'ES256', es256Kid, { iss: origin, ...claims }, typ)
    },
    mintEd25519Token(claims, typ = 'at+jwt') {
      return signJwt(ed25519.privateKey, 'EdDSA', ed25519Kid, { iss: origin, ...claims }, typ)
    },
    close: () => closeServer(server),
  }
}

export interface Dhis2Upstream {
  readonly origin: string
  readonly statsUrl: string
  close(): Promise<void>
}

/**
 * Loopback synthetic DHIS2 tracker upstream backing the maintained
 * `dhis2-tracker` Adapter example. Counts incoming `POST /api/tracker` writes
 * per tracked-entity UID so live tests can verify that same-key idempotency
 * replay produces exactly one upstream write.
 */
export async function startDhis2Upstream(): Promise<Dhis2Upstream> {
  const entities = [
    {
      trackedEntity: 'EeBJ3Sn9uLg',
      trackedEntityType: 'cQWYtUfH6Vx',
      orgUnit: 'slSrf7H9lMf',
      createdAt: '2017-01-20T10:44:02.770',
      updatedAt: '2017-05-26T11:46:22.372',
      inactive: false,
      deleted: false,
      potentialDuplicate: false,
      attributes: [],
    },
    {
      trackedEntity: 'NdDm4A3gVXz',
      trackedEntityType: 'cQWYtUfH6Vx',
      orgUnit: 'slSrf7H9lMf',
      createdAt: '2017-01-20T10:40:31.623',
      updatedAt: '2017-01-20T10:40:31.913',
      inactive: false,
      deleted: false,
      potentialDuplicate: false,
      attributes: [],
    },
  ]
  const createCounts: Record<string, number> = {}
  let origin = ''

  const server = createServer(async (request, response) => {
    try {
      const url = new URL(request.url ?? '/', origin)
      if (request.method === 'GET' && url.pathname === '/__stats') {
        sendJson(response, 200, { createCounts })
        return
      }
      if (request.method === 'GET' && url.pathname === '/api/tracker/trackedEntities') {
        const page = Math.max(1, Number(url.searchParams.get('page') ?? '1'))
        const pageSize = Math.max(1, Number(url.searchParams.get('pageSize') ?? '5'))
        const start = (page - 1) * pageSize
        const slice = entities.slice(start, start + pageSize)
        const pageCount = Math.max(1, Math.ceil(entities.length / pageSize))
        sendJson(response, 200, {
          pager: { page, pageSize, total: entities.length, pageCount },
          trackedEntities: slice,
        })
        return
      }
      if (request.method === 'GET' && url.pathname.startsWith('/api/tracker/trackedEntities/')) {
        const uid = decodeURIComponent(url.pathname.slice('/api/tracker/trackedEntities/'.length))
        const found = entities.find(item => item.trackedEntity === uid)
        if (!found) {
          sendJson(response, 404, { httpStatusCode: 404, status: 'ERROR', message: 'Not found' })
          return
        }
        sendJson(response, 200, found)
        return
      }
      if (request.method === 'POST' && url.pathname === '/api/tracker') {
        const payload = JSON.parse((await readBody(request)).toString('utf8')) as {
          trackedEntities?: Array<{ trackedEntity?: string }>
        }
        const uid = payload.trackedEntities?.[0]?.trackedEntity ?? 'unknown'
        createCounts[uid] = (createCounts[uid] ?? 0) + 1
        sendJson(response, 200, {
          status: 'OK',
          validationReport: { errorReports: [], warningReports: [] },
          stats: { created: 1, updated: 0, deleted: 0, ignored: 0, total: 1 },
          bundleReport: {
            typeReportMap: {
              RELATIONSHIP: { trackerType: 'RELATIONSHIP', stats: { created: 0, updated: 0, deleted: 0, ignored: 0, total: 0 }, objectReports: [] },
              EVENT: { trackerType: 'EVENT', stats: { created: 0, updated: 0, deleted: 0, ignored: 0, total: 0 }, objectReports: [] },
              TRACKED_ENTITY: {
                trackerType: 'TRACKED_ENTITY',
                stats: { created: 1, updated: 0, deleted: 0, ignored: 0, total: 1 },
                objectReports: [{ trackerType: 'TRACKED_ENTITY', uid, errorReports: [] }],
              },
              ENROLLMENT: { trackerType: 'ENROLLMENT', stats: { created: 0, updated: 0, deleted: 0, ignored: 0, total: 0 }, objectReports: [] },
            },
          },
        })
        return
      }
      sendJson(response, 404, { status: 'ERROR', message: 'Not found' })
    } catch {
      sendJson(response, 500, { status: 'ERROR', message: 'Internal error' })
    }
  })

  origin = await listen(server)
  return {
    origin,
    statsUrl: `${origin}/__stats`,
    close: () => closeServer(server),
  }
}

export interface EvidenceDefinitionsFixture {
  readonly origin: string
  readonly configurationId: string
  close(): Promise<void>
}

/**
 * Loopback Evidence definitions catalog fixture exposing one holder-bound
 * requirement for `evidence-oid4vci serve` startup discovery. Matches the
 * maintained `registry.evidence-definitions/v1` contract.
 */
export function createEvidenceDefinitionsFixture(audience: string): { server: Server; configurationId: string } {
  const traceId = '4bf92f3577b34da6a3ce929d0e0e4736'
  const traceparent = `00-${traceId}-00f067aa0ba902b7-01`
  const configurationId = 'urn:example:requirement:holder-bound'
  const definitions = {
    schema: 'registry.evidence-definitions/v1',
    assuranceProfile: 'local',
    audience,
    issuedBy: 'https://registry.example.test',
    providedBy: 'https://provider.example.test',
    maximumHolderBoundBatchSize: 4,
    definitions: [{
      handle: 'holder-bound',
      requirement: configurationId,
      configurationRevision: 'sha256:' + '0'.repeat(64),
      kind: 'criterion',
      subjectBindingMode: 'holder-bound',
      evidenceType: 'urn:example:evidence-type:holder-bound',
      purpose: 'urn:example:purpose:demonstration',
      responseFormats: ['sd-jwt-vc', 'sd-jwt-vc-batch'],
      referenceFrameworks: ['urn:example:framework:synthetic'],
      subjects: [{
        role: 'primary',
        cardinality: 'one',
        selector: {
          profile: 'synthetic-identifier-v1',
          valueOrigin: 'request',
          fields: [{ type: 'string', name: 'identifier', minimumBytes: 1, maximumBytes: 64 }],
        },
      }],
      concepts: [{ handle: 'outcome', concept: 'urn:example:concept:outcome', required: true, form: { type: 'boolean' } }],
    }],
  }

  const server = createServer((request, response) => {
    const auth = request.headers.authorization ?? ''
    if (request.method === 'GET' && request.url === '/v1/evidence-definitions') {
      if (!auth.startsWith('Bearer ') || auth.length <= 7) {
        sendJson(response, 401, {
          type: 'https://id.registrystack.org/problems/registry-evidence/auth/invalid-credential',
          title: 'Bearer access token is invalid',
          status: 401,
          detail: 'bearer access token validation failed',
          code: 'auth.invalid-credential',
          traceId,
        }, {
          'content-type': 'application/problem+json',
          'registry-posture': 'development',
          traceparent,
        })
        return
      }
      sendJson(response, 200, definitions, {
        'registry-posture': 'development',
        traceparent,
      })
      return
    }
    sendJson(response, 404, { status: 404, title: 'Not found' })
  })

  return { server, configurationId }
}

export async function startEvidenceDefinitionsFixture(audience: string): Promise<EvidenceDefinitionsFixture> {
  const { server, configurationId } = createEvidenceDefinitionsFixture(audience)
  const origin = await listen(server)
  return { origin, configurationId, close: () => closeServer(server) }
}

export interface SessionGatewayOptions {
  readonly distDir: string
  readonly livePagePath: string
  readonly sessionPublicOrigin: string
  readonly sessionCheckOrigin: string
  readonly upstreams: Readonly<Record<string, string>>
  readonly anonymousUpstreams: Readonly<Record<string, string>>
}

export interface SessionGateway {
  readonly origin: string
  close(): Promise<void>
}

const staticContentTypes: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
}

function relayHeaders(headers: Headers, response: ServerResponse, strip: readonly string[] = []): void {
  const skipped = new Set(['transfer-encoding', 'connection', 'keep-alive', 'content-length', ...strip])
  const out: Record<string, string | string[]> = {}
  headers.forEach((value, name) => {
    const lower = name.toLowerCase()
    if (skipped.has(lower) || lower === 'set-cookie') return
    out[name] = value
  })
  const cookies = headers.getSetCookie()
  if (cookies.length > 0) out['set-cookie'] = cookies
  for (const [name, value] of Object.entries(out)) response.setHeader(name, value)
}

/**
 * Same-origin loopback gateway mirroring `registry-session`'s Envoy boundary:
 * - Serves `/staff/` and the built `@registrystack/client` ESM bundle from `dist/`.
 * - Forwards `/session/*` to `registry-session`'s public listener.
 * - Guards `/api/<module>/*` for browser-supported modules via `registry-session`'s
 *   private `/check/` listener, stripping browser cookies and attaching only the
 *   server-held bearer token returned by `/check/`, and stripping
 *   `registry-session-answer` from upstream product answers.
 * - Forwards anonymous public Discovery reads under `/api/discovery/*`.
 * - Refuses every unlisted `/api/*` path so server-only products stay unpublished.
 */
export async function startSessionGateway(options: SessionGatewayOptions): Promise<SessionGateway> {
  const distRoot = resolve(options.distDir)
  let origin = ''

  const server = createServer(async (request, response) => {
    try {
      const url = new URL(request.url ?? '/', origin)
      const method = request.method ?? 'GET'
      const body = method === 'GET' || method === 'HEAD' ? undefined : await readBody(request)

      if (method === 'GET' && (url.pathname === '/staff/' || url.pathname === '/staff/index.html'
        || url.pathname === '/evidence/' || url.pathname === '/evidence/index.html')) {
        const html = readFileSync(options.livePagePath)
        response.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'content-length': String(html.length) })
        response.end(html)
        return
      }

      if (method === 'GET' && url.pathname.startsWith('/dist/')) {
        const rel = normalize(url.pathname.slice('/dist/'.length)).replace(/^(\.\.(\/|\\|$))+/, '')
        const filePath = resolve(distRoot, rel)
        if (!filePath.startsWith(distRoot + '/') && filePath !== distRoot) {
          response.writeHead(403)
          response.end()
          return
        }
        try {
          const bytes = readFileSync(filePath)
          const type = staticContentTypes[extname(filePath)] ?? 'application/octet-stream'
          response.writeHead(200, { 'content-type': type, 'content-length': String(bytes.length) })
          response.end(bytes)
        } catch {
          response.writeHead(404)
          response.end()
        }
        return
      }

      if (url.pathname.startsWith('/session/')) {
        const forwardHeaders = new Headers()
        for (const key of ['cookie', 'origin', 'sec-fetch-site', 'content-type', 'accept']) {
          const value = request.headers[key]
          if (typeof value === 'string') forwardHeaders.set(key, value)
        }
        const upstream = await fetch(`${options.sessionPublicOrigin}${url.pathname}${url.search}`, {
          method,
          headers: forwardHeaders,
          body: body ? new Uint8Array(body) : undefined,
          redirect: 'manual',
        })
        const bytes = Buffer.from(await upstream.arrayBuffer())
        response.statusCode = upstream.status
        relayHeaders(upstream.headers, response)
        response.setHeader('content-length', String(bytes.length))
        response.end(bytes)
        return
      }

      for (const [prefix, targetOrigin] of Object.entries(options.anonymousUpstreams)) {
        if (url.pathname === prefix || url.pathname.startsWith(prefix + '/')) {
          const rewritten = url.pathname.slice(prefix.length) || '/'
          const forwardHeaders = new Headers()
          for (const key of ['accept', 'content-type']) {
            const value = request.headers[key]
            if (typeof value === 'string') forwardHeaders.set(key, value)
          }
          const upstream = await fetch(`${targetOrigin}${rewritten}${url.search}`, {
            method,
            headers: forwardHeaders,
            body: body ? new Uint8Array(body) : undefined,
            redirect: 'manual',
          })
          const bytes = Buffer.from(await upstream.arrayBuffer())
          response.statusCode = upstream.status
          relayHeaders(upstream.headers, response, ['registry-session-answer'])
          response.setHeader('content-length', String(bytes.length))
          response.end(bytes)
          return
        }
      }

      for (const [prefix, targetOrigin] of Object.entries(options.upstreams)) {
        if (url.pathname === prefix || url.pathname.startsWith(prefix + '/')) {
          const checkHeaders = new Headers()
          for (const key of ['cookie', 'origin', 'sec-fetch-site', 'registry-client']) {
            const value = request.headers[key]
            if (typeof value === 'string') checkHeaders.set(key, value)
          }
          const check = await fetch(`${options.sessionCheckOrigin}/check${url.pathname}${url.search}`, {
            method,
            headers: checkHeaders,
            redirect: 'manual',
          })
          if (check.status !== 200) {
            const denied = Buffer.from(await check.arrayBuffer())
            response.statusCode = check.status
            relayHeaders(check.headers, response)
            response.setHeader('content-length', String(denied.length))
            response.end(denied)
            return
          }
          const authorization = check.headers.get('authorization')
          const rewritten = url.pathname.slice(prefix.length) || '/'
          const forwardHeaders = new Headers()
          for (const [key, value] of Object.entries(request.headers)) {
            const lower = key.toLowerCase()
            if (['host', 'cookie', 'authorization', 'connection', 'content-length', 'transfer-encoding'].includes(lower)) {
              continue
            }
            if (typeof value === 'string') forwardHeaders.set(key, value)
          }
          if (authorization) forwardHeaders.set('authorization', authorization)
          const upstream = await fetch(`${targetOrigin}${rewritten}${url.search}`, {
            method,
            headers: forwardHeaders,
            body: body ? new Uint8Array(body) : undefined,
            redirect: 'manual',
          })
          const bytes = Buffer.from(await upstream.arrayBuffer())
          response.statusCode = upstream.status
          // Mirror Envoy: strip the session answer marker from every product response.
          relayHeaders(upstream.headers, response, ['registry-session-answer'])
          response.setHeader('content-length', String(bytes.length))
          response.end(bytes)
          return
        }
      }

      sendJson(response, 404, { error: 'not_found' })
    } catch {
      sendJson(response, 502, { error: 'gateway_error' })
    }
  })

  origin = await listen(server)
  return { origin, close: () => closeServer(server) }
}

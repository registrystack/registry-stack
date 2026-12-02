import { constants } from 'node:fs'
import { lstat, open, readdir } from 'node:fs/promises'
import { createServer } from 'node:http'
import { extname, join } from 'node:path'
import { healthPath, localId, loopbackOrigin, readAuthorization } from './config.mjs'
import { maxRequestBodySize } from './host.mjs'

const maxResponseSize = 4 * 1024 * 1024
const maxStaticSize = 32 * 1024 * 1024
const timeout = 15_000
const segment = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u
const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/iu
const revision = /^[1-9][0-9]{0,18}$/u
const maximumRevision = '9223372036854775807'
const contentTypes = new Map([
  ['.css', 'text/css; charset=utf-8'],
  ['.html', 'text/html; charset=utf-8'],
  ['.ico', 'image/x-icon'],
  ['.js', 'text/javascript; charset=utf-8'],
  ['.mjs', 'text/javascript; charset=utf-8'],
  ['.png', 'image/png'],
  ['.svg', 'image/svg+xml'],
  ['.woff2', 'font/woff2'],
])

class RequestError extends Error {
  constructor(status, message) {
    super(message)
    this.status = status
  }
}

// A route segment that stands for one product-assigned UUID. `{revision}`
// stands for one Record revision number.
const placeholders = new Set(['{recordId}', '{record_id}', '{taskId}', '{runId}'])

function compilePaths(paths = []) {
  if (!Array.isArray(paths)) throw new Error('Expected a list of preview routes per method.')
  return paths.map((path) => {
    const parts = typeof path === 'string' && path.length <= 256 && path.startsWith('/v1/') ? path.slice(1).split('/') : []
    if (parts.length < 2 || parts.filter(part => placeholders.has(part)).length > 1
      || parts.filter(part => part === '{revision}').length > 1
      || !parts.every(part => segment.test(part) || placeholders.has(part) || part === '{revision}')) {
      throw new Error('Expected an exact /v1/ preview route with at most one {recordId}, {record_id}, {taskId} or {runId} and at most one {revision}.')
    }
    return parts
  })
}

// The exact GET and POST routes one actor may reach on one product.
export function compileRoutes(routes = {}) {
  const compiled = new Map([['GET', compilePaths(routes.get)], ['POST', compilePaths(routes.post)]])
  return (method, path) => {
    const parts = path.slice(1).split('/')
    return Boolean(compiled.get(method)?.some(route =>
      route.length === parts.length && route.every((part, index) => {
        const value = parts[index]
        if (placeholders.has(part)) return uuid.test(value)
        if (part === '{revision}') return revision.test(value) && (value.length < maximumRevision.length || value <= maximumRevision)
        return part === value
      }),
    ))
  }
}

// The gateway options for each actor, in plan order. An actor's gateway gets
// only that actor's credential files, and for each product only the routes the
// actor declares for its kind. Functions run under the actor's own BReg
// credential, and an actor without one serves no function route.
export function actorGatewayOptions(artifact, actors) {
  const policy = previewPolicy(artifact.preview)
  const kinds = new Map((artifact.routeProducts ?? []).map(product => [product.id, product.kind]))
  kinds.set(artifact.product.id, 'breg')
  const none = compileRoutes({})
  return actors.map(actor => {
    const routes = policy.actors.get(actor.name)
    const products = Object.fromEntries(Object.entries(actor.products).map(([id, product]) => {
      const kind = kinds.get(id)
      return [id, {
        origin: product.baseUrl,
        profile: product.profile,
        authorization: () => readAuthorization(product.authorizationFile),
        allows: kind !== undefined && Object.hasOwn(routes, kind) ? routes[kind] : none,
      }]
    }))
    const breg = Object.hasOwn(actor.products, artifact.product.id) ? actor.products[artifact.product.id] : undefined
    return {
      origin: actor.origin,
      port: actor.port,
      actor: actor.name,
      products,
      functionAuthorization: breg ? () => readAuthorization(breg.authorizationFile) : null,
    }
  })
}

export function previewPolicy(preview) {
  const page = preview.page === '/' ? '/index.html' : preview.page
  if (typeof page !== 'string' || !/^\/(?:[A-Za-z0-9][A-Za-z0-9_-]*\/)*[A-Za-z0-9][A-Za-z0-9_-]*\.html$/u.test(page)) {
    throw new Error('The preview needs a local HTML page.')
  }
  if (!Array.isArray(preview.functions) || preview.functions.some(name => !localId.test(name))
    || new Set(preview.functions).size !== preview.functions.length) {
    throw new Error('Expected distinct preview function IDs.')
  }
  const coordinatorFunctions = preview.coordinatorFunctions === undefined ? [] : preview.coordinatorFunctions
  if (!Array.isArray(coordinatorFunctions)
    || coordinatorFunctions.some(name => typeof name !== 'string' || !localId.test(name) || preview.functions.includes(name))
    || new Set(coordinatorFunctions).size !== coordinatorFunctions.length) {
    throw new Error('Expected distinct Coordinator-only function IDs outside the page selection.')
  }
  if (preview.functions.length + coordinatorFunctions.length > 64) {
    throw new Error('The preview exceeds the 64-function limit.')
  }
  if ((preview.actors === undefined) === (preview.breg === undefined)) {
    throw new Error('Expected either one actor with BReg routes or an actors map.')
  }
  const actors = new Map()
  if (preview.actors !== undefined) {
    const entries = typeof preview.actors === 'object' && preview.actors !== null ? Object.entries(preview.actors) : []
    if (entries.length < 1 || entries.length > 8 || entries.some(([name, routes]) => !localId.test(name)
      || typeof routes !== 'object' || routes === null
      || Object.keys(routes).some(kind => !['breg', 'casework', 'coordinator'].includes(kind)))) {
      throw new Error('Expected one to eight preview actors with breg, casework or coordinator routes.')
    }
    for (const [name, routes] of entries) {
      actors.set(name, Object.fromEntries(Object.entries(routes).map(([kind, set]) => [kind, compileRoutes(set)])))
    }
  }
  const allowsBreg = preview.breg === undefined ? () => false : compileRoutes(preview.breg)
  return {
    page,
    functions: new Set(preview.functions),
    coordinatorFunctions: new Set(coordinatorFunctions),
    actors,
    allowsBreg,
  }
}

export async function collectStaticFiles(directory) {
  if (!(await lstat(directory)).isDirectory()) throw new Error('The preview output needs a directory.')
  const files = new Map()
  let size = 0
  async function walk(root, prefix) {
    for (const entry of await readdir(root, { withFileTypes: true })) {
      if (!segment.test(entry.name) || entry.isSymbolicLink()) continue
      const path = join(root, entry.name)
      const route = prefix + '/' + entry.name
      if (entry.isDirectory()) {
        await walk(path, route)
      } else if (entry.isFile() && contentTypes.has(extname(entry.name))) {
        const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
        try {
          const info = await file.stat()
          if (!info.isFile()) throw new Error('The preview output needs regular files.')
          if (info.size > maxStaticSize - size) throw new Error('The preview output exceeds 32 MiB.')
          const chunks = []
          let length = 0
          for (;;) {
            const chunk = Buffer.allocUnsafe(Math.min(64 * 1024, maxStaticSize - size + 1))
            const { bytesRead } = await file.read(chunk)
            if (bytesRead === 0) break
            size += bytesRead
            length += bytesRead
            if (size > maxStaticSize) throw new Error('The preview output exceeds 32 MiB.')
            chunks.push(chunk.subarray(0, bytesRead))
          }
          files.set(route, { data: Buffer.concat(chunks, length), type: contentTypes.get(extname(entry.name)) })
        } finally {
          await file.close()
        }
      }
    }
  }
  await walk(directory, '')
  return files
}

async function readRequestBody(request) {
  const chunks = []
  let length = 0
  for await (const chunk of request.iterator({ destroyOnReturn: false })) {
    length += chunk.length
    if (length > maxRequestBodySize) throw new RequestError(413, 'Payload too large')
    chunks.push(chunk)
  }
  return Buffer.concat(chunks)
}

async function readResponseBody(response) {
  let length = 0
  const chunks = []
  if (!response.body) return Buffer.alloc(0)
  for await (const chunk of response.body) {
    length += chunk.length
    if (length > maxResponseSize) throw new Error('Preview upstream response exceeds its limit.')
    chunks.push(chunk)
  }
  return Buffer.concat(chunks)
}

const responseSecurity = { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' }

function sendError(response, status, message) {
  response.writeHead(status, { ...responseSecurity, connection: 'close', 'content-type': 'application/json' })
  response.end(JSON.stringify({ message }))
}

// The products one gateway reaches, keyed by service product ID. Each carries
// its loopback origin, the access profile the gateway pins (or null for a
// product that selects no profile by query), the routes the actor may use,
// and the actor's own credential for that product.
function gatewayProducts({ productId, profile, breg, authorization, preview, products }) {
  if (products !== undefined) {
    const entries = Object.entries(products)
    if (!entries.length || entries.some(([id, product]) => !localId.test(id)
      || typeof product.allows !== 'function' || typeof product.authorization !== 'function'
      || !(product.profile === null || typeof product.profile === 'string'))) {
      throw new Error('Expected preview products with routes, a profile and a credential.')
    }
    return new Map(entries.map(([id, product]) => [id, { ...product, origin: loopbackOrigin(product.origin) }]))
  }
  if (!localId.test(productId)) throw new Error('The preview needs a local product ID.')
  return new Map([[productId, {
    origin: loopbackOrigin(breg), profile, authorization, allows: compileRoutes(preview.breg),
  }]])
}

export async function startPreviewGateway({
  origin: initialOrigin,
  port,
  productId,
  profile,
  breg,
  products: declaredProducts,
  actor = null,
  application,
  authorization,
  functionAuthorization = authorization,
  publicDirectory,
  preview,
  functionKey,
}) {
  const products = gatewayProducts({ productId, profile, breg, authorization, preview, products: declaredProducts })
  const policy = previewPolicy(preview)
  const applicationOrigin = application === undefined && !policy.functions.size ? null : loopbackOrigin(application)
  if (typeof functionAuthorization !== 'function' && functionAuthorization !== null) {
    throw new Error('The preview needs the actor credential for its functions, or null to serve none.')
  }
  const files = await collectStaticFiles(publicDirectory)
  if (!files.has(policy.page)) throw new Error('The preview output is missing the configured HTML page.')
  let origin = initialOrigin

  async function relay(request, response, target, authorization, privateFunction = false) {
    const headers = new Headers({ authorization: await authorization() })
    if (privateFunction && functionKey) headers.set('x-registry-preview-function', functionKey)
    for (const name of ['accept', 'content-type', 'if-match', 'idempotency-key']) {
      const value = request.headers[name]
      if (typeof value === 'string') headers.set(name, value)
    }
    const upstream = await fetch(target, {
      method: request.method,
      body: request.method === 'POST' ? await readRequestBody(request) : undefined,
      headers,
      redirect: 'error',
      signal: AbortSignal.timeout(timeout),
    })
    const body = await readResponseBody(upstream)
    const result = { ...responseSecurity }
    for (const name of ['content-type', 'etag', 'retry-after']) {
      const value = upstream.headers.get(name)
      if (value !== null) result[name] = value
    }
    response.writeHead(upstream.status, result).end(body)
  }

  async function route(request, response) {
    const { method, url: rawTarget, headers } = request
    const [rawPath, ...search] = rawTarget.split('?')
    if (headers.host !== new URL(origin).host || request.headersDistinct.host?.length !== 1) {
      throw new RequestError(403, 'Use the local preview address')
    }
    if (method === 'GET' && rawTarget === healthPath) {
      response.writeHead(204, responseSecurity).end()
      return
    }
    // The actor this origin serves, so one built page can show its controls.
    // It carries no credential and answers only the page.
    if (actor !== null && method === 'GET' && rawTarget === '/_rstack/actor') {
      if (headers['registry-client'] !== 'page' || (headers.origin !== undefined && headers.origin !== origin)
        || (headers['sec-fetch-site'] !== undefined && headers['sec-fetch-site'] !== 'same-origin')) {
        throw new RequestError(403, 'Open the service page to make this request')
      }
      response.writeHead(200, { ...responseSecurity, 'content-type': 'application/json' })
        .end(JSON.stringify({ actor }))
      return
    }
    if (!rawPath.startsWith('/') || rawTarget.length > 8192 || rawTarget.includes('#') ||
      (rawPath !== '/' && !rawPath.slice(1).split('/').every(part => segment.test(part)))) {
      throw new RequestError(404, 'Unknown preview route')
    }
    const url = new URL(rawPath + (search.length ? '?' + search.join('?') : ''), origin)

    const isApi = ['/api', '/registry', '/_rstack'].some(prefix => rawPath === prefix || rawPath.startsWith(prefix + '/'))
    if (!isApi && method === 'GET') {
      const file = files.get(rawPath === '/' ? policy.page : rawPath)
      if (file) {
        response.writeHead(200, {
          ...responseSecurity,
          'content-type': file.type,
          'content-security-policy': "default-src 'self'; base-uri 'none'; frame-ancestors 'none'",
        }).end(file.data)
        return
      }
      if (rawPath === '/favicon.ico') {
        response.writeHead(204, responseSecurity).end()
        return
      }
    }
    if (headers['registry-client'] !== 'page'
      || (headers.origin !== undefined && headers.origin !== origin)
      || (headers['sec-fetch-site'] !== undefined && headers['sec-fetch-site'] !== 'same-origin')
      || (method === 'POST' && headers.origin !== origin)) {
      throw new RequestError(403, 'Open the service page to make this request')
    }
    if (applicationOrigin && functionAuthorization && method === 'POST' && rawPath.startsWith('/api/functions/') && !url.search) {
      const name = rawPath.slice('/api/functions/'.length)
      if (policy.functions.has(name)) {
        await relay(request, response, applicationOrigin + '/functions/' + name, functionAuthorization, true)
        return
      }
    }
    const [, prefix, id, ...rest] = rawPath.split('/')
    const product = prefix === 'registry' ? products.get(id) : undefined
    if (product && rest.length) {
      const productPath = '/' + rest.join('/')
      if (product.allows(method, productPath)) {
        if (product.profile === null) {
          // A product that selects no profile by query takes no query at all.
          if (url.search) throw new RequestError(404, 'Unknown preview route')
        } else {
          const requestedProfiles = url.searchParams.getAll('accessProfile')
          if (requestedProfiles.length > 1 || requestedProfiles.some(value => value !== product.profile)) {
            throw new RequestError(403, 'The request selects another access profile')
          }
          url.searchParams.set('accessProfile', product.profile)
        }
        await relay(request, response, product.origin + productPath + url.search, product.authorization)
        return
      }
    }
    throw new RequestError(404, 'Unknown preview route')
  }

  const server = createServer({
    requestTimeout: timeout,
    headersTimeout: timeout,
    connectionsCheckingInterval: 1000,
  }, (request, response) => {
    route(request, response).catch((error) => {
      if (!(error instanceof RequestError)) console.error('The preview could not complete a request.')
      sendError(response, error instanceof RequestError ? error.status : 502,
        error instanceof RequestError ? error.message : 'Preview service unavailable')
    })
  })
  server.setTimeout(timeout, socket => socket.destroy())
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, '127.0.0.1', resolve)
  })
  origin = 'http://127.0.0.1:' + server.address().port
  return {
    origin,
    close() {
      return new Promise((resolve, reject) => {
        server.close(error => error ? reject(error) : resolve())
        server.closeAllConnections()
      })
    },
  }
}

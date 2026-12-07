import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { once } from 'node:events'
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { createServer, request } from 'node:http'
import { tmpdir } from 'node:os'
import { isAbsolute, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { parse } from 'yaml'
import {
  applyClaimSession, claimServiceClient, claimServiceScope,
} from '../../../../deploy/examples/business-registration/tests/claim-config.mjs'
import { actorGatewayOptions, compileRoutes, startPreviewGateway } from '../gateway.mjs'
import { functionHostAuthorizer, startFunctionHost } from '../host.mjs'
import { createCallPasses, startCallListener, functionCallHeaders, functionDoorHeaders } from '../call-pass.mjs'
import {
  deployments, registrarReference, sessionFunctionNotFound, sessionFunctionOutcome, sessionFunctionPaths, sessionFunctionReadOrigins,
  sessionFunctionRefused, sessionFunctionWriteOrigins,
} from './route-parity-fixtures.mjs'

const root = fileURLToPath(new URL('../../../../', import.meta.url))
const examples = join(root, 'products/platform/examples/service-previews')
const reference = join(root, 'deploy/examples/business-registration')
const sampleId = '00000000-0000-4000-8000-000000000001'
const caseworkOpenApi = join(root, 'products/casework/generated/registry-casework.openapi.json')
// Deployment-side scope exceptions:
// - Module prefixes forward any method and path. Compare the declared upstream
//   browser contract, since Envoy applies prefix routing and upstreams decide admission.
// - /session/* serves Session's sign-in and identity flow. Dev uses synthetic identities.
// - /apply/ serves the reference UI. Page and asset routes are outside the browser API.
const developmentOnly = new Map([
  ['GET /_rstack/ready', 'The development supervisor checks preview readiness.'],
  ['GET /_rstack/actor', 'The development-only permit-review page uses this to select its synthetic actor. Deployed pages obtain identity through Session.'],
])

function route(method, path) {
  return { method, path, parameters: Array.from(path.matchAll(/\{([^{}]+)\}/gu), match => match[1]) }
}

const expand = path => path.replace(/\{([^{}]+)\}/gu, (_, name) => name === 'revision' ? '1' : sampleId)

function describeRoute({ method, path, parameters }) {
  return method + ' ' + path + (parameters.length ? ' [' + parameters.join(', ') + ']' : '')
}

function assertRouteParity(development, deployed, exceptions = new Map()) {
  const local = new Set(development.map(describeRoute))
  const production = new Set(deployed.map(describeRoute))
  for (const [exception, reason] of exceptions) {
    assert(local.delete(exception), 'Unused development-only exception: ' + exception + ' (' + reason + ')')
    assert(!production.has(exception), 'Deployment now serves the development-only route: ' + exception)
  }
  const developmentExtra = [...local].filter(key => !production.has(key)).sort()
  const deploymentExtra = [...production].filter(key => !local.has(key)).sort()
  assert(developmentExtra.length === 0 && deploymentExtra.length === 0,
    'Browser route parity failed\nDevelopment only: ' + developmentExtra.join(', ') +
    '\nDeployment only: ' + deploymentExtra.join(', '))
}

for (const [label, seeded, message] of [
  ['path', route('GET', '/registry/businesses/v1/entries/businesses/{recordId}'), /entries\/businesses/u],
  ['method', route('POST', '/registry/businesses/v1/records/businesses/{recordId}'), /POST/u],
  ['parameter', route('GET', '/registry/businesses/v1/records/businesses/{businessId}'), /businessId/u],
]) {
  test('route parity reports a seeded ' + label + ' change', () => {
    const original = route('GET', '/registry/businesses/v1/records/businesses/{recordId}')
    assert.throws(() => assertRouteParity([original], [seeded]), message)
  })
}

test('route parity rejects an unused development-only exception', () => {
  const ready = new Map([['GET /_rstack/ready', developmentOnly.get('GET /_rstack/ready')]])
  assert.throws(() => assertRouteParity([], [], ready), /Unused development-only exception: GET \/_rstack\/ready/u)
})

test('route parity rejects a development-only exception served by the deployment', () => {
  const ready = route('GET', '/_rstack/ready')
  const exceptions = new Map([['GET /_rstack/ready', developmentOnly.get('GET /_rstack/ready')]])
  assert.throws(() => assertRouteParity([ready], [ready], exceptions), /Deployment now serves the development-only route: GET \/_rstack\/ready/u)
})

function envoyPrefixRewrite(routes, module) {
  const matcher = module.prefix.endsWith('/') ? 'prefix' : 'path_separated_prefix'
  const envoyRoute = routes.find(candidate => candidate.match[matcher] === module.prefix)
  assert(envoyRoute, 'Missing Envoy ' + matcher + ' for ' + module.prefix)
  const rewrite = envoyRoute.route.prefix_rewrite
  assert.equal(rewrite, module.prefixRewrite)
  return rewrite
}

for (const [prefix, prefixRewrite, matcher, wrongMatcher] of [
  ['/api/functions/register-business', '/functions/register-business', 'path_separated_prefix', 'prefix'],
  ['/registry/businesses/', '/', 'prefix', 'path_separated_prefix'],
]) {
  test('route parity reads Envoy ' + matcher + ' for ' + prefix, () => {
    const routes = [{ match: { [matcher]: prefix }, route: { prefix_rewrite: prefixRewrite } }]
    assert.equal(envoyPrefixRewrite(routes, { prefix, prefixRewrite }), prefixRewrite)
  })

  test('route parity rejects Envoy ' + wrongMatcher + ' for ' + prefix, () => {
    const routes = [{ match: { [wrongMatcher]: prefix }, route: { prefix_rewrite: prefixRewrite } }]
    assert.throws(() => envoyPrefixRewrite(routes, { prefix, prefixRewrite }), /Missing Envoy/u)
  })
}

// Each method and path Casework serves, with whether it takes a request body.
async function caseworkOperations() {
  const { paths } = JSON.parse(await readFile(caseworkOpenApi, 'utf8'))
  return Object.entries(paths).flatMap(([path, item]) => Object.entries(item)
    .filter(([method]) => ['get', 'post', 'put', 'delete'].includes(method))
    .map(([method, operation]) => ({ method: method.toUpperCase(), path, body: operation.requestBody !== undefined })))
}

async function deployedRoutes(scratch, deployment) {
  const binary = process.env.REGISTRY_SESSION_BIN ?? join(root, 'target/debug/registry-session')
  assert(isAbsolute(binary), 'Use an absolute REGISTRY_SESSION_BIN path.')

  const runtime = parse(await readFile(join(reference, 'session.yaml'), 'utf8'))
  if (deployment.claim) {
    applyClaimSession(runtime)
    const declaration = await readFile(join(examples, 'business-registration/service.yaml'))
    runtime.functions.declarationDigest = 'sha256:' + createHash('sha256').update(declaration).digest('hex')
    // Mirror the deployed session-functions output with a fixture key reference.
    // The checked assembly does not need any signing key material.
    const role = 'claim-service'
    Object.assign(runtime.functions.entries['claim-business'], {
      timeoutSeconds: 10,
      asService: { role, products: [{ product: 'businesses', module: 'businesses' }] },
    })
    runtime.functions.serviceIdentities = [{
      role, clientId: claimServiceClient, signingKeyRef: 'secret:file/claim-service.jwk',
      requiredScopes: { businesses: [claimServiceScope] },
    }]
  } else if (!deployment.reference) {
    runtime.modules = deployment.modules.map(({ id, product, prefix, rewrite }) => ({
      id, product, prefix, signIns: ['registrar'],
      audience: product === 'breg' ? 'person' : 'urn:example:' + id,
      upstream: { cluster: id, prefixRewrite: rewrite },
    }))
    if (deployment.functions) {
      runtime.functions.entries = Object.fromEntries(Object.entries(deployment.functions).map(([id, { callerModules }]) =>
        [id, { prefix: '/api/functions/' + id, callers: { page: { signIns: ['registrar'] } },
          asCaller: callerModules.map(module => ({ module, product: module })) }]))
    } else {
      delete runtime.functions
      delete runtime.passCheckListener
      delete runtime.gateway.service.passCheckPort
      delete runtime.gateway.functionHost
      delete runtime.gateway.internalDoors
    }
  }
  const runtimePath = join(scratch, 'session.json')
  await writeFile(runtimePath, JSON.stringify(runtime), { mode: 0o600 })

  const assembly = join(scratch, 'envoy.json')
  const inventory = join(scratch, 'inventory.json')
  const session = (...args) => execFileSync(binary, [
    '--runtime-config', runtimePath, 'gateway', 'envoy', '--posture', 'production', ...args,
  ], { encoding: 'utf8' })
  const clusters = [...runtime.modules, ...runtime.pages].map(entry => entry.upstream.cluster)
  const edge = deployment.reference ? parse(await readFile(join(reference, 'edge.yaml'), 'utf8')) : null
  const upstreams = clusters.flatMap((name, index) => {
    if (!edge) return ['--upstream', name + '=127.0.0.1:' + (8100 + 100 * index)]
    // The claim overlay adds this first hop beside the listeners in edge.yaml.
    if (deployment.claim && name === 'claim-pages') return ['--upstream', 'claim-pages=127.0.0.1:8201']
    const hop = edge.static_resources.listeners.find(listener => listener.name === 'to_' + name)
    assert(hop, 'Missing reference first hop for ' + name)
    const { address, port_value: port } = hop.address.socket_address
    return ['--upstream', name + '=' + address + ':' + port]
  })
  session('--standalone-out', assembly, '--listen', new URL(runtime.publicOrigin).host,
    '--tls-certificate', join(scratch, 'app.crt'), '--tls-key', join(scratch, 'app.key'), ...upstreams)
  session('--verify-assembled', assembly, '--route-inventory-out', inventory, '--checked-route', deployment.selected)

  const checked = JSON.parse(await readFile(inventory, 'utf8'))
  const assemblyBytes = await readFile(assembly)
  assert.equal(checked.gatewayDigest, 'sha256:' + createHash('sha256').update(assemblyBytes).digest('hex'))
  const config = JSON.parse(assemblyBytes)
  const manager = config.static_resources.listeners[0].filter_chains[0].filters[0].typed_config
  const [host] = manager.route_config.virtual_hosts
  const csrf = manager.http_filters.find(filter => filter.name === 'registry-session.csrf')
  assert.deepEqual(csrf.typed_config.additional_origins ?? [], [])
  for (const route of host.routes) {
    assert.deepEqual(route.typed_per_filter_config?.[csrf.name]?.additional_origins ?? [], [])
  }
  const routes = []
  assert.deepEqual(checked.modules.map(module => module.id).sort(), Object.keys(deployment.upstreams).sort(),
    'Checked Session modules differ from the declared upstream browser contract.')
  // The checked assembly supplies the mounts and rewrites. The upstream
  // declarations supply the methods and path templates, including parameter names.
  for (const module of checked.modules) {
    const rewrite = envoyPrefixRewrite(host.routes, module)
    for (const [method, paths] of Object.entries(deployment.upstreams[module.id])) {
      for (const path of paths) {
        assert(path.startsWith(rewrite), 'Upstream route ' + path + ' falls outside the rewrite ' + rewrite)
        routes.push(route(method, module.prefix + path.slice(rewrite.length)))
      }
    }
  }
  const functions = checked.functions ?? []
  assert.deepEqual(functions.map(entry => entry.id).sort(), Object.keys(deployment.functions ?? {}).sort())
  for (const entry of functions) {
    const { method, callerModules } = deployment.functions[entry.id]
    assert.deepEqual(entry.modules, callerModules, 'Checked caller modules for ' + entry.id)
    routes.push(route(method, entry.prefix))
  }
  return { routes }
}

// The functions a preview serves, as rstack dev reads them from service.yaml:
// a function with a page caller, or with no callers, is the page's, and one
// with a machine or Coordinator caller and no page caller has no page route.
function servedFunctions(service) {
  const declared = service.functions ?? {}
  assert.ok(typeof declared === 'object' && !Array.isArray(declared), 'Expected service.yaml functions as a mapping.')
  const functions = []
  const coordinatorFunctions = []
  for (const [id, { callers } = {}] of Object.entries(declared)) {
    if (callers === undefined || callers.page !== undefined) functions.push(id)
    else if (callers.machine !== undefined || callers.coordinator !== undefined) coordinatorFunctions.push(id)
    else assert.fail('Expected a page, machine or coordinator caller: ' + id)
  }
  return { functions, coordinatorFunctions }
}

async function developmentRoutes(t, scratch, name, { caseworkShapes = [] } = {}) {
  const project = join(examples, name)
  const service = parse(await readFile(join(project, 'service.yaml'), 'utf8'))
  const preview = { ...parse(await readFile(join(project, 'dev.yaml'), 'utf8')).preview, ...servedFunctions(service) }
  const ids = Object.fromEntries(Object.entries(service.products).map(([kind, product]) => {
    const members = product.projects ? Object.keys(product.projects) : [kind]
    assert.equal(members.length, 1, 'Expected one preview member for ' + kind)
    return [kind, members[0]]
  }))
  const artifact = {
    preview,
    product: { id: ids.breg },
    routeProducts: Object.entries(ids).map(([kind, id]) => ({ kind, id })),
  }

  // The real rstack dev actor inputs are assembled during startup from product
  // grants, credentials and reserved listeners. Use synthetic inputs here so
  // the route check runs without a product or database startup. The probes
  // cover declared routes across actors. Undeclared routes and per-actor
  // authorization are outside this check's scope.
  const observedTargets = []
  const observedCredentials = []
  const upstream = createServer((request, response) => {
    observedTargets.push(request.url)
    observedCredentials.push([request.headers.authorization, request.headers['registry-source-authorization'],
      request.headers['registry-source-profile']])
    response.writeHead(200, {
      'content-type': 'application/json',
      'x-content-type-options': 'nosniff',
    }).end('"ok"')
  })
  upstream.listen(0, '127.0.0.1')
  await once(upstream, 'listening')
  t.after(() => {
    upstream.close()
    upstream.closeAllConnections()
  })
  const origin = 'http://127.0.0.1:' + upstream.address().port
  const authorizationFile = join(scratch, 'authorization')
  await writeFile(authorizationFile, 'Authorization: Bearer synthetic\n')
  const publicDirectory = join(scratch, 'public')
  await mkdir(publicDirectory)
  await writeFile(join(publicDirectory, preview.page === '/' ? 'index.html' : preview.page.slice(1)), '<title>Parity</title>')

  const operations = await caseworkOperations()
  const takesBody = (kind, method, path) => kind === 'casework'
    && operations.some(operation => operation.method === method && operation.path === path && operation.body)
  const actorOptions = (actor, planned = artifact) => actorGatewayOptions(planned, [{
    name: actor,
    port: 0,
    products: Object.fromEntries(Object.entries(ids).map(([kind, id]) => [
      id, { baseUrl: origin, profile: ['breg', 'casework'].includes(kind) ? actor : null, authorizationFile },
    ])),
  }])[0]
  // The person a gateway signs in as, whom its page functions act for.
  const person = actor => ({ subject: actor + '-subject', issuer: 'https://issuer.example', signInKind: actor })
  const routes = []
  for (const [actor, products] of Object.entries(preview.actors ?? { [preview.actor]: { breg: preview.breg } })) {
    const options = preview.actors ? actorOptions(actor) : {
      port: 0, productId: ids.breg, profile: actor, breg: origin, authorization: async () => 'Bearer synthetic',
    }
    const gateway = await startPreviewGateway({
      ...options, application: origin, publicDirectory, preview, person: person(actor),
    })
    t.after(() => gateway.close())
    const headers = { origin: gateway.origin, 'registry-client': 'page' }
    for (const local of ['/_rstack/ready', ...(preview.actors ? ['/_rstack/actor'] : [])]) {
      const response = await fetch(gateway.origin + local, { headers })
      assert.equal(response.status, local.endsWith('/ready') ? 204 : 200, local)
      await response.text()
      routes.push(route('GET', local))
    }
    const admitted = []
    for (const [kind, methods] of Object.entries(products)) {
      for (const [method, paths] of Object.entries(methods)) {
        for (const path of paths) {
          admitted.push([route(method.toUpperCase(), '/registry/' + ids[kind] + path), path, takesBody(kind, method.toUpperCase(), path)])
        }
      }
    }
    // Every actor's gateway serves the page's functions, each call with a pass.
    for (const name of preview.functions) admitted.push([route('POST', '/api/functions/' + name), '/functions/' + name])
    for (const [entry, upstreamPath, body] of admitted) {
      const label = actor + ': ' + describeRoute(entry)
      await probe(gateway, headers, entry, upstreamPath, body, label)
      observedCredentials.pop()
      routes.push(entry)
    }
  }
  async function probe(gateway, headers, entry, upstreamPath, body, label) {
    const response = await fetch(gateway.origin + expand(entry.path), {
      method: entry.method,
      headers: body ? { ...headers, 'content-type': 'application/json' } : headers,
      body: body ? '{}' : undefined,
    })
    assert.equal(response.status, 200, label)
    assert.equal(response.headers.get('content-type'), 'application/json', label)
    assert.equal(await response.text(), '"ok"', label)
    assert.equal(observedTargets.length, 1, label)
    assert.equal(new URL(observedTargets.pop(), origin).pathname, expand(upstreamPath), label)
  }
  if (caseworkShapes.length) {
    const casework = {}
    for (const { method, path } of caseworkShapes) {
      (casework[method.toLowerCase()] ??= []).push(path)
      assert.ok(operations.some(operation => operation.method === method && operation.path === path), method + ' ' + path)
    }
    const prober = 'prober'
    const probing = { ...preview, actors: { [prober]: { casework } } }
    const gateway = await startPreviewGateway({
      ...actorOptions(prober, { ...artifact, preview: probing }), application: origin, publicDirectory, preview: probing,
      person: person(prober),
    })
    t.after(() => gateway.close())
    const headers = { origin: gateway.origin, 'registry-client': 'page' }
    for (const { method, path } of caseworkShapes) {
      const entry = route(method, '/registry/' + ids.casework + path)
      await probe(gateway, headers, entry, path, takesBody('casework', method, path), describeRoute(entry))
      assert.deepEqual(observedCredentials.pop(), ['Bearer synthetic', undefined, undefined], describeRoute(entry))
    }
  }
  const exceptions = new Map(developmentOnly)
  if (!preview.actors) exceptions.delete('GET /_rstack/actor')
  return { routes, exceptions }
}

test('shipped development routes agree with their declared browser API contracts under checked Session prefixes', async t => {
  const shipped = (await readdir(examples, { withFileTypes: true })).filter(entry => entry.isDirectory()).map(entry => entry.name).sort()
  assert.deepEqual(Object.keys(deployments).sort(), shipped)
  for (const name of shipped) {
    await t.test(name, async t => {
      const scratch = await mkdtemp(join(tmpdir(), 'registry-route-parity-'))
      try {
        const deployment = await deployedRoutes(scratch, deployments[name])
        const development = await developmentRoutes(t, scratch, name)
        assertRouteParity(development.routes, deployment.routes, development.exceptions)
      } finally {
        await rm(scratch, { recursive: true })
      }
    })
  }
})

test('the registrar-only reference still passes the checked Session inventory', async t => {
  const scratch = await mkdtemp(join(tmpdir(), 'registry-route-parity-'))
  t.after(() => rm(scratch, { recursive: true }))
  await deployedRoutes(scratch, registrarReference)
})

test('all 25 Casework review calls use ordinary module routing and one credential', async t => {
  const scratch = await mkdtemp(join(tmpdir(), 'registry-route-parity-'))
  try {
    const { shapes } = JSON.parse(await readFile(join(root, 'products/casework/contracts/source-pair-routes.json'), 'utf8'))
    assert.equal(shapes.length, 25)
    await developmentRoutes(t, scratch, 'permit-review', { caseworkShapes: shapes })
  } finally {
    await rm(scratch, { recursive: true })
  }
})

test('the review door adopts an already-bound loopback socket', async t => {
  const reservation = createServer()
  reservation.listen(0, '127.0.0.1')
  await once(reservation, 'listening')
  t.after(() => { if (reservation.listening) reservation.close() })
  const { port } = reservation.address()
  // The child receives the reserved handle on stdin, as in a guarded run.
  const script = `
    import { startReviewDoor } from ${JSON.stringify(new URL('../review-door.mjs', import.meta.url).href)}
    const door = await startReviewDoor({ fd: 0, port: ${port}, actors: [] })
    process.stdout.write(door.origin + '\\n')
  `
  const child = spawn(process.execPath, ['--input-type=module', '-e', script], {
    stdio: [reservation._handle.fd, 'pipe', 'pipe'],
  })
  const closed = once(child, 'close')
  t.after(async () => { child.kill(); await closed })
  const chunks = []
  child.stderr.on('data', chunk => chunks.push(chunk))
  const ready = await Promise.race([
    once(child.stdout, 'data', { signal: AbortSignal.timeout(5_000) }).then(([chunk]) => String(chunk).trim()),
    closed.then(() => Buffer.concat(chunks).toString('utf8')),
  ])
  assert.equal(ready, 'http://127.0.0.1:' + port)
  const contender = createServer()
  contender.listen(port, '127.0.0.1')
  await assert.rejects(once(contender, 'listening'), { code: 'EADDRINUSE' })
  await new Promise(resolve => reservation.close(resolve))
  const answer = await fetch(ready + '/source/v1/registry', {
    headers: { authorization: 'Bearer synthetic' },
  })
  assert.equal(answer.headers.get('registry-session-answer'), '1')
  assert.equal(answer.status, 401)
  await answer.body.cancel()
})

test('preview review authorization keeps a replaced Casework bearer only until its expiry', async () => {
  const { reviewAuthorization } = await import('../review-door.mjs')
  let now = 1_000
  const signed = exp => 'Bearer header.' + Buffer.from(JSON.stringify({ exp })).toString('base64url') + '.signature'
  const previous = signed(2)
  let current = previous
  const credentials = reviewAuthorization(async () => current, () => now)
  assert.equal(await credentials.read(), previous)
  current = signed(4)
  assert.equal(await credentials.read(), current)
  assert.equal(await credentials.has(previous), true)
  now = 2_000
  assert.equal(await credentials.has(previous), false)
  assert.equal(await credentials.has(current), true)
  assert.equal(await credentials.has('Bearer unknown'), false)
})

test('the private preview review door applies the shared Session shapes and swaps the actor credential', async t => {
  const { startReviewDoor } = await import('../review-door.mjs')
  const cases = JSON.parse(await readFile(join(root, 'crates/registry-session/tests/fixtures/review-door.json'), 'utf8'))
  assert.equal(cases.length, 27)
  const seen = []
  const breg = createServer((req, res) => {
    seen.push({ method: req.method, path: req.url, headers: req.headers })
    res.writeHead(200, {
      'content-type': 'application/json', 'registry-session-answer': '1',
      'registry-source-authorization': 'Bearer forged', 'x-source-version': '1',
    }).end('{}')
  })
  breg.listen(0, '127.0.0.1')
  await once(breg, 'listening')
  t.after(() => new Promise(resolve => breg.close(resolve)))
  const logs = []
  let readable = true
  const door = await startReviewDoor({
    port: 0,
    source: 'http://127.0.0.1:' + breg.address().port,
    profile: 'reviewer',
    actors: [
      { name: 'reviewer', casework: async authorization => authorization === 'Bearer casework-person', breg: async () => 'Bearer breg-reviewer' },
      { name: 'other', casework: async authorization => {
        if (!readable) throw new Error('private credential details')
        return authorization === 'Bearer casework-other'
      } },
    ],
    log: line => logs.push(line),
  })
  t.after(() => door.close())
  // Use the raw request target, including for paths WHATWG URL normalizes.
  const send = (method, path, authorization = 'Bearer casework-person') => new Promise((resolve, reject) => {
    const outgoing = request(door.origin, { method, path, headers: {
      ...(authorization === null ? {} : { authorization }),
      cookie: 'review-test=1',
      'proxy-authorization': 'Bearer proxy',
      'registry-source-authorization': 'Bearer forged',
      'registry-source-profile': 'forged',
      'registry-function-authority': 'forged',
      'registry-run-id': 'forged',
      'registry-call-id': 'forged',
      'registry-access-reason': 'review',
      'x-source-client': 'casework',
    } }, res => {
      let body = ''
      res.setEncoding('utf8')
      res.on('data', chunk => { body += chunk })
      res.on('error', reject)
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }))
    })
    outgoing.on('error', reject)
    outgoing.on('connect', (res, socket, head) => {
      let body = head.toString('utf8')
      socket.setEncoding('utf8')
      socket.on('data', chunk => { body += chunk })
      socket.on('error', reject)
      socket.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }))
      socket.resume()
    })
    outgoing.end()
  })
  const problem = (reply, status, kind, title) => {
    assert.equal(reply.status, status)
    assert.equal(reply.headers['registry-session-answer'], '1')
    assert.equal(reply.headers['cache-control'], 'no-store')
    assert.equal(reply.headers['content-type'], 'application/problem+json')
    assert.deepEqual(JSON.parse(reply.body), {
      type: 'https://id.registrystack.org/problems/registry-platform/session/' + kind,
      status, code: 'session.' + kind, title,
    })
  }
  for (const [method, path, status] of cases) {
    const reply = await send(method, path)
    assert.equal(reply.status, status, method + ' ' + path)
    if (status === 200) {
      assert.equal(reply.headers['registry-session-answer'], undefined)
      assert.equal(reply.headers['registry-source-authorization'], undefined)
      assert.equal(reply.headers['x-source-version'], '1')
      assert.equal(seen.length, 1)
      const [actual] = seen.splice(0)
      assert.equal(actual.method, method)
      assert.equal(actual.path, path.slice('/source'.length))
      assert.equal(actual.headers.authorization, 'Bearer breg-reviewer')
      assert.equal(actual.headers['registry-access-reason'], 'review')
      assert.equal(actual.headers['x-source-client'], 'casework')
      for (const forbidden of ['cookie', 'proxy-authorization', 'registry-source-authorization', 'registry-source-profile',
        'registry-function-authority', 'registry-run-id', 'registry-call-id']) {
        assert.equal(actual.headers[forbidden], undefined)
      }
    } else {
      assert.equal(seen.length, 0)
      problem(reply, 403, 'refused', 'Forbidden')
    }
  }
  const registry = cases[0][1]
  for (const authorization of [null, ['Bearer casework-person', 'Bearer casework-person'], 'Bearer one, Bearer two', 'Basic token']) {
    problem(await send('GET', registry, authorization), 403, 'refused', 'Forbidden')
  }
  for (const authorization of ['Bearer breg-reviewer', 'Bearer service-identity', 'Bearer other-run']) {
    problem(await send('GET', registry, authorization), 401, 'expired', 'Session expired')
  }
  problem(await send('GET', registry, 'Bearer casework-other'), 403, 'refused', 'Forbidden')
  assert.equal(seen.length, 0)
  readable = false
  assert.equal((await send('GET', registry)).status, 200)
  assert.equal(seen.length, 1)
  problem(await send('GET', registry, 'Bearer unknown'), 401, 'expired', 'Session expired')
  assert.match(logs.join('\n'), /Casework credential unavailable for other\./u)
  assert.doesNotMatch(logs.join('\n'), /private credential details/u)
})

test('route parity rejects a seeded extra module in a checked Session inventory', async () => {
  const deployment = structuredClone(deployments['medical-renewal'])
  deployment.modules.push({ id: 'extra', product: 'breg', prefix: '/registry/extra/', rewrite: '/' })
  const scratch = await mkdtemp(join(tmpdir(), 'registry-route-parity-'))
  try {
    await assert.rejects(deployedRoutes(scratch, deployment), {
      message: /Checked Session modules differ/u,
      actual: ['extra', 'licences'],
      expected: ['licences'],
    })
  } finally {
    await rm(scratch, { recursive: true })
  }
})


// The machine and pass door refusal table in Session's contract. Signed tokens
// are generated independently of the gateway's verifier.
test('function doors return the Session statuses, codes and headers', async t => {
  const { person, machineNamed, machineDefault, coordinator: coordinatorFixture } = JSON.parse(await readFile(
    new URL('../../../../crates/registry-session/tests/fixtures/caller-headers.json', import.meta.url), 'utf8'))
  const named = machineNamed.decoded
  const defaultCaller = machineDefault.decoded
  const coordinatorCaller = coordinatorFixture.decoded
  const root = await mkdtemp(join(tmpdir(), 'registry-function-door-parity-'))
  t.after(() => rm(root, { recursive: true }))
  await writeFile(join(root, 'index.html'), '<p>Preview</p>')
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
  const issuer = 'https://preview-issuer.example'
  const audience = 'urn:registry:service:parity:functions'
  const now = Math.floor(Date.now() / 1000)
  const jwt = (claims = {}, typ = 'at+jwt') => {
    const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url')
    const signed = encode({ alg: 'ES256', typ }) + '.' + encode({
      iss: issuer, aud: audience, sub: named.clientId, client_id: named.clientId,
      scope: 'function:draft', iat: now, exp: now + 300, registry_actor_kind: 'service', ...claims,
    })
    return signed + '.' + sign('sha256', Buffer.from(signed), { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')
  }
  const seen = []
  const logs = []
  const forwardedPaths = []
  const peer = createServer((request, response) => {
    seen.push(request.headers)
    forwardedPaths.push(request.url)
    response.writeHead(204).end()
  })
  peer.listen(0, '127.0.0.1')
  await once(peer, 'listening')
  t.after(() => new Promise(resolve => peer.close(resolve)))
  const passes = createCallPasses({ limit: 1 })
  const gateway = await startPreviewGateway({
    application: 'http://127.0.0.1:' + peer.address().port, publicDirectory: root,
    preview: { page: '/', breg: {}, functions: ['draft', 'page-only'], coordinatorFunctions: ['workflow', 'default-only'] }, origin: null, port: 0, passes, log: line => logs.push(line),
    products: { records: { origin: 'http://127.0.0.1:9', profile: null, allows: compileRoutes({}), authorization: () => 'unused' } },
    person: { subject: person.decoded.person.subject, issuer: person.decoded.person.issuer, signInKind: person.decoded.person.signInKind },
    machine: { issuer, audience, jwk: publicKey.export({ format: 'jwk' }),
      functions: {
        draft: { [named.clientId]: { kind: named.via, role: named.role }, 'clock-client': { kind: named.via, role: named.role } },
        'default-only': { [defaultCaller.clientId]: { kind: defaultCaller.via, role: defaultCaller.role } },
        workflow: { [coordinatorCaller.clientId]: { kind: coordinatorCaller.via, role: coordinatorCaller.role } },
      } },
  })
  t.after(() => gateway.close())
  const call = (name, token, headers = {}, keyed = true) => fetch(gateway.origin + '/api/machine/functions/' + name, {
    method: 'POST', headers: { ...(keyed && { 'idempotency-key': 'test-call-key' }),
      ...(token && { authorization: 'Bearer ' + token }), ...headers },
  })
  const problem = async (name, token, expected) => {
    const answer = await call(name, token)
    assert.equal(answer.headers.get('content-type'), 'application/problem+json')
    const body = await answer.json()
    assert.deepEqual([answer.status, body.code, answer.headers.get('registry-session-answer'),
      answer.headers.get('cache-control'), answer.headers.get('www-authenticate'), answer.headers.get('retry-after')], expected)
    assert.equal(answer.headers.has('registry-call-id'), answer.status === 429)
    if (answer.status === 401) assert.deepEqual(body, {
      type: 'https://id.registrystack.org/problems/registry-platform/session/refused',
      title: 'Forbidden', status: 401, code: 'session.refused',
    })
  }
  const unauthorized = [401, 'session.refused', '1', 'no-store', 'Bearer', null]
  for (const invalid of [
    undefined, jwt({}, 'JWT'), jwt({ aud: [audience, 'urn:other'] }), jwt({ aud: 'urn:other' }),
    jwt({ azp: 'different' }), jwt({ registry_actor_kind: 'person' }), jwt({ scope: 'function:other' }),
    jwt({ act: {} }), jwt({ may_act: {} }), jwt({ registry_grant_other: true }),
    jwt({ exp: now + 331 }), jwt({ iss: 'https://another.example' }), jwt({ iat: now - 60, exp: now - 31 }),
    jwt({ nonce: 'an-id-token-claim' }), jwt({ typ: 'ID' }),
    jwt({ nbf: now + 100 }), jwt({ client_id: coordinatorCaller.clientId }), 'bad.signature.parts',
  ]) await problem('draft', invalid, unauthorized)
  for (const token of [undefined, 'bad.signature.parts', jwt({ aud: 'urn:other' }), jwt({ client_id: 'unconfigured-client' })]) {
    for (const name of ['draft', 'missing', 'page-only']) await problem(name, token, unauthorized)
  }
  const notFound = [sessionFunctionNotFound.status, sessionFunctionNotFound.code, '1', 'no-store', null, null]
  await problem('missing', jwt(), notFound)
  await problem('page-only', jwt(), notFound)
  const missingKey = await call('draft', jwt(), {}, false)
  assert.deepEqual([missingKey.status, missingKey.headers.get('registry-session-answer'), missingKey.headers.get('cache-control')],
    [400, '1', 'no-store'])
  assert.equal(missingKey.headers.get('registry-call-id'), null)
  const keyProblem = await missingKey.json()
  assert.deepEqual([keyProblem.title, keyProblem.code, keyProblem.detail], [
    'Forbidden', 'session.refused', 'Machine requests other than GET or HEAD require one idempotency-key header.',
  ])
  assert.equal(seen.length, 0)
  const admitted = await call('draft', jwt(), {
    origin: 'null', referer: 'https://other.invalid',
    cookie: '__Host-ReGiStRy-SeSsIoN=synthetic; theme=dark; ReGiStRy-SiGnIn=synthetic',
    'registry-run-id': 'unverified', 'registry-call-run-id': 'forged',
  })
  assert.equal(admitted.status, 204)
  assert.match(admitted.headers.get('registry-call-id') ?? '', /^[0-9a-f]{32}$/u)
  const incoming = seen[0]
  assert.equal(incoming.authorization, undefined)
  assert.equal(incoming.cookie, undefined)
  assert.equal(incoming['registry-run-id'], undefined)
  assert.equal(incoming['registry-call-run-id'], undefined)
  assert.deepEqual(JSON.parse(Buffer.from(incoming[functionCallHeaders.caller], 'base64url').toString()),
    named)
  await problem('draft', jwt(), [429, 'session.rate-limited', '1', 'no-store', null, '1'])
  const coordinator = jwt({ client_id: coordinatorCaller.clientId, scope: 'function:workflow function:draft' })
  await problem('draft', coordinator, unauthorized)
  const run = {
    'registry-run-id': sampleId, 'registry-run-step': 'digest', 'registry-run-attempt': '2', 'registry-run-timeout': '200',
  }
  for (const [headers, status, code, title] of [
    [{}, 400, 'coordinator-run-headers', 'Invalid Coordinator run headers'],
    [{ ...run, 'registry-run-attempt': '0' }, 400, 'coordinator-run-headers', 'Invalid Coordinator run headers'],
    [{ ...run, 'registry-run-attempt': '4294967296' }, 400, 'coordinator-run-headers', 'Invalid Coordinator run headers'],
    [{ ...run, 'registry-run-timeout': '18446744073709551616' }, 400, 'coordinator-run-headers', 'Invalid Coordinator run headers'],
    [run, 504, 'coordinator-timeout', 'Coordinator call timed out'],
    [{ ...run, 'registry-run-timeout': '0' }, 504, 'coordinator-timeout', 'Coordinator call timed out'],
  ]) {
    const answer = await call('workflow', coordinator, headers)
    assert.deepEqual([answer.status, answer.headers.get('registry-session-answer'), answer.headers.get('cache-control'),
      answer.headers.get('www-authenticate'), answer.headers.get('registry-call-pass')], [status, '1', 'no-store', null, null])
    const callId = answer.headers.get('registry-call-id')
    assert.match(callId ?? '', /^[0-9a-f]{32}$/u)
    assert.ok(logs.some(line => line.includes(callId) && line.includes(coordinatorCaller.clientId)
      && line.includes('session.' + code)), 'each verified refusal logs its caller, call ID and reason')
    assert.ok(logs.every(line => !line.includes(coordinator)), 'the log omits the credential')
    assert.deepEqual(await answer.json(), {
      type: 'https://id.registrystack.org/problems/registry-platform/session/' + code,
      title, status, code: 'session.' + code,
    })
  }
  await problem('workflow', jwt(), unauthorized)
  assert.equal(seen.length, 1)
  const workflow = await call('workflow', coordinator, {
    'registry-run-id': sampleId, 'registry-run-step': 'digest',
    'registry-run-attempt': '0'.repeat(12) + '2', 'registry-run-timeout': '0'.repeat(24) + '800',
    'registry-call-run-attempt': '99',
  })
  assert.equal(workflow.status, 204)
  assert.deepEqual([seen[1]['registry-call-run-id'], seen[1]['registry-call-run-step'], seen[1]['registry-call-run-attempt']],
    [sampleId, 'digest', '2'])
  assert.ok(Number(seen[1][functionCallHeaders.timeout]) <= 600)
  assert.equal(seen[1]['registry-run-id'], undefined)
  assert.deepEqual(JSON.parse(Buffer.from(seen[1][functionCallHeaders.caller], 'base64url').toString()),
    coordinatorCaller)

  const pageAnswer = await fetch(gateway.origin + '/api/functions/draft', {
    method: 'POST', headers: { origin: gateway.origin, 'registry-client': 'page',
      cookie: '__Host-ReGiStRy-SeSsIoN=synthetic; prefs=a,b; ReGiStRy-SiGnIn=synthetic' },
  })
  assert.equal(pageAnswer.status, 204)
  assert.equal(seen[2].cookie, 'prefs=a,b')
  const clock = await call('draft', jwt({ client_id: 'clock-client', nbf: now + 10 }))
  assert.equal(clock.status, 204)
  assert.deepEqual(JSON.parse(Buffer.from(seen[2][functionCallHeaders.caller], 'base64url').toString()),
    { ...person.decoded, person: { ...person.decoded.person, claims: {} } })
  const defaultAnswer = await call('default-only/urn:123?q=a%20b', jwt({ client_id: defaultCaller.clientId, scope: 'function:default-only' }))
  assert.equal(defaultAnswer.status, 204)
  assert.equal(forwardedPaths[4], '/functions/default-only/urn:123?q=a%20b')
  assert.deepEqual(JSON.parse(Buffer.from(seen[4][functionCallHeaders.caller], 'base64url').toString()), defaultCaller)

})

async function pageFunctionParity(t, options, answer = (_request, response) => response.writeHead(204).end()) {
  const directory = await mkdtemp(join(tmpdir(), 'registry-page-function-parity-'))
  t.after(() => rm(directory, { recursive: true }))
  await writeFile(join(directory, 'index.html'), '<p>Preview</p>')
  const seen = []
  const peer = createServer((request, response) => {
    seen.push({ method: request.method, url: request.url, headers: request.headers })
    answer(request, response)
  })
  peer.listen(0, '127.0.0.1')
  await once(peer, 'listening')
  t.after(() => new Promise(resolve => peer.close(resolve)))
  const gateway = await startPreviewGateway({
    port: 0, application: 'http://127.0.0.1:' + peer.address().port, publicDirectory: directory,
    preview: { page: '/', breg: {}, functions: ['draft'] },
    products: { records: { origin: 'http://127.0.0.1:9', profile: null, allows: compileRoutes({}), authorization: () => 'unused' } },
    person: { subject: 'person', issuer: 'https://issuer.example', signInKind: 'reviewer' },
    ...options,
  })
  t.after(() => gateway.close())
  return { gateway, seen }
}

test('the preview admits a page HEAD without Origin just as Session does', async t => {
  const { gateway, seen } = await pageFunctionParity(t)
  const call = headers => fetch(gateway.origin + '/api/functions/draft', { method: 'HEAD', headers })
  const allowed = await call({ 'registry-client': 'page' })
  assert.equal(allowed.status, 204)
  assert.match(allowed.headers.get('registry-call-id') ?? '', /^[0-9a-f]{32}$/u)
  assert.equal((await call({ 'registry-client': 'page', origin: 'https://other.example' })).status, 403)
  assert.equal((await call({})).status, 403)
  assert.deepEqual(seen.map(call => call.method), ['HEAD'])
})

test('function write origins follow the Envoy and Session checks in order', async t => {
  const { gateway, seen } = await pageFunctionParity(t)
  const call = (door, name, method, headers) => fetch(gateway.origin + door + name, {
    method, headers: { 'registry-client': 'page', ...headers },
  })
  for (const [label, headers, known, unknown] of sessionFunctionWriteOrigins(gateway.origin)) {
    await t.test(label, async () => {
      const methods = ['POST', 'PUT', 'PATCH', 'DELETE']
      const before = seen.length
      for (const method of methods) {
        for (const [name, expected] of [['draft', known], ['missing', unknown]]) {
          const answer = await call('/api/functions/', name, method, headers)
          const marker = answer.headers.get('registry-session-answer')
          const callId = answer.headers.get(functionCallHeaders.id)
          if (expected === 'csrf') {
            assert.deepEqual([answer.status, marker, callId], [403, null, null])
            assert.equal(answer.headers.get('content-type'), 'text/plain')
            assert.equal(await answer.text(), 'Invalid origin')
          } else if (expected === 'admitted') {
            // Envoy admitted the origin and Session reached the session
            // check. Preview already has its synthetic signed-in person.
            assert.deepEqual([answer.status, marker], [204, null])
            assert.match(callId ?? '', /^[0-9a-f]{32}$/u)
          } else {
            const problem = expected === 'refused' ? sessionFunctionRefused : sessionFunctionNotFound
            assert.deepEqual([answer.status, marker, await answer.json()], [problem.status, '1', problem])
            if (name === 'draft') assert.match(callId ?? '', /^[0-9a-f]{32}$/u)
            else assert.equal(callId, null)
          }
          const machine = await call('/api/machine/functions/', name, method, headers)
          assert.deepEqual([machine.status, machine.headers.get('registry-session-answer'),
            machine.headers.get('www-authenticate'), machine.headers.get(functionCallHeaders.id),
            await machine.json()], [401, '1', 'Bearer', null, { ...sessionFunctionRefused, status: 401 }])
        }
      }
      assert.deepEqual(seen.slice(before).map(request => request.method), known === 'admitted' ? methods : [])
    })
  }
})

test('function read origins and lookup refusals follow Envoy and Session', async t => {
  const { gateway, seen } = await pageFunctionParity(t)
  for (const [label, headers, known] of sessionFunctionReadOrigins(gateway.origin)) {
    await t.test(label, async () => {
      const before = seen.length
      for (const method of ['GET', 'HEAD']) {
        for (const [name, expected] of [['draft', known], ['missing', 'not-found']]) {
          const answer = await fetch(gateway.origin + '/api/functions/' + name, { method, headers })
          const marker = answer.headers.get('registry-session-answer')
          const callId = answer.headers.get(functionCallHeaders.id)
          if (name === 'draft') assert.match(callId ?? '', /^[0-9a-f]{32}$/u)
          else assert.equal(callId, null)
          if (expected === 'admitted') {
            assert.deepEqual([answer.status, marker], [204, null])
          } else {
            const problem = expected === 'refused' ? sessionFunctionRefused : sessionFunctionNotFound
            assert.deepEqual([answer.status, marker], [problem.status, '1'])
            if (method === 'HEAD') {
              assert.equal(answer.headers.get('content-type'), null)
              assert.equal(await answer.text(), '')
            } else {
              assert.equal(answer.headers.get('content-type'), 'application/problem+json')
              assert.deepEqual(await answer.json(), problem)
            }
          }
        }
      }
      assert.deepEqual(seen.slice(before).map(request => request.method), known === 'admitted' ? ['GET', 'HEAD'] : [])
    })
  }
})

test('the preview relays the function outcome header only on answers', async t => {
  const { header, answers } = sessionFunctionOutcome
  const { gateway, seen } = await pageFunctionParity(t, {}, (request, response) => {
    const { status, value } = answers[request.url.split('/').at(-1)]
    response.writeHead(status, value === null ? {} : { [header]: value }).end('Function refused')
  })
  for (const [path, { status, value }] of Object.entries(answers)) {
    const answer = await fetch(gateway.origin + '/api/functions/draft/' + path, {
      headers: { 'registry-client': 'page', [header.toUpperCase()]: value ?? 'not-written' },
    })
    assert.deepEqual([answer.status, answer.headers.get(header), await answer.text()], [status, value, 'Function refused'])
  }
  assert.deepEqual(seen.map(call => call.headers[header]), [undefined, undefined, undefined])
})

test('the preview function host strips an outcome header from a direct Coordinator call', async t => {
  const { header, answers } = sessionFunctionOutcome
  const { status, value } = answers['not-written']
  const key = 'synthetic-preview-host-key-0123456789'
  const seen = []
  const host = await startFunctionHost(new Map([['draft', request => {
    seen.push(request.headers.get(header))
    return new Response('Function refused', { status, headers: { [header]: value } })
  }]]), { authorize: functionHostAuthorizer(key), machineFunctions: new Set(['draft']), coordinatorOnly: new Set() })
  t.after(() => host.close())
  const answer = await fetch(host.origin + '/functions/draft', {
    headers: { authorization: 'Bearer ' + key, [header.toUpperCase()]: 'unknown' },
  })
  assert.deepEqual([answer.status, answer.headers.get(header), await answer.text()], [status, value, 'Function refused'])
  assert.deepEqual(seen, [null])
})

test('preview page function paths admit Session subpaths and mark an unknown function not found', async t => {
  const { gateway, seen } = await pageFunctionParity(t)
  const send = (path, headers = { 'registry-client': 'page' }) => fetch(gateway.origin + path, { headers })
  const { allowed: suffixes, refused } = sessionFunctionPaths
  for (const suffix of suffixes) {
    const answer = await send('/api/functions/draft' + suffix)
    assert.equal(answer.status, 204, suffix)
    assert.match(answer.headers.get(functionCallHeaders.id) ?? '', /^[0-9a-f]{32}$/u)
  }
  for (const headers of [{ 'registry-client': 'page' }, {}]) {
    const unknown = await send('/api/functions/missing/subpath', headers)
    assert.deepEqual([unknown.status, unknown.headers.get('registry-session-answer'),
      unknown.headers.get('content-type'), unknown.headers.get(functionCallHeaders.id)],
    [sessionFunctionNotFound.status, '1', 'application/problem+json', null])
    assert.deepEqual(await unknown.json(), sessionFunctionNotFound)
  }
  for (const suffix of refused) {
    const invalid = await send('/api/functions/draft' + suffix)
    assert.equal(invalid.status, 403, suffix)
    assert.equal(invalid.headers.get('registry-session-answer'), '1')
    assert.equal((await invalid.json()).code, 'session.refused')
  }
  assert.deepEqual(seen.map(call => call.url), suffixes.map(suffix => '/functions/draft' + suffix))
})

test('the preview pass door streams uploads and preserves an unmarked 413 from the product', async t => {
  const productLimit = 64 * 1024
  const seenBodies = []
  const product = createServer(async (request, response) => {
    let length = 0
    for await (const chunk of request) {
      if (length === 0) product.emit('upload-started')
      length += chunk.length
    }
    seenBodies.push(length)
    if (length > productLimit) {
      // The deployed pass door removes this marker from upstream responses.
      response.writeHead(413, { 'content-type': 'text/plain', 'registry-session-answer': '1' })
        .end('Product request exceeds its limit.')
    } else {
      response.writeHead(204).end()
    }
  })
  product.listen(0, '127.0.0.1')
  await once(product, 'listening')
  t.after(() => new Promise(resolve => product.close(resolve)))
  const passes = createCallPasses()
  const door = await startCallListener({ passes, log() {} })
  t.after(() => door.close())
  const declarationDigest = 'd'.repeat(64)
  const { gateway, seen } = await pageFunctionParity(t, {
    passes, declarationDigest, functionProducts: { draft: ['records'] }, functionLimits: { draft: { bodyBytes: 32 } },
    products: { records: { origin: 'http://127.0.0.1:' + product.address().port, profile: null,
      allows: compileRoutes({}), authorization: () => 'synthetic' } },
  })
  const admitted = await fetch(gateway.origin + '/api/functions/draft', { headers: { 'registry-client': 'page' } })
  assert.equal(admitted.status, 204)
  const swap = body => fetch(door.origin + '/products/records/v1/records', {
    method: 'POST', body, duplex: 'half', signal: AbortSignal.timeout(5000), headers: {
      authorization: 'Bearer ' + seen[0].headers[functionCallHeaders.pass],
      [functionDoorHeaders.authority]: 'caller',
      [functionDoorHeaders.declarationDigest]: declarationDigest,
    },
  })
  assert.equal((await swap(Buffer.alloc(productLimit))).status, 204)
  assert.deepEqual(seenBodies, [productLimit])

  // The client holds the second chunk until the product sees the first.
  const upstreamStarted = once(product, 'upload-started', { signal: AbortSignal.timeout(3000) })
  async function* upload() {
    yield Buffer.alloc(productLimit)
    await upstreamStarted
    yield Buffer.alloc(1)
  }
  const refused = await swap(upload())
  assert.deepEqual([refused.status, refused.headers.get('content-type'), refused.headers.get('cache-control'),
    refused.headers.get(functionCallHeaders.id), refused.headers.get('registry-session-answer')],
  [413, 'text/plain', 'no-store', null, null])
  assert.equal(await refused.text(), 'Product request exceeds its limit.')
  assert.deepEqual(seenBodies, [productLimit, productLimit + 1])
})

test('the preview refuses the same pass release headers as Session and keeps the pass live', async t => {
  const forbidden = JSON.parse(await readFile(
    join(root, 'crates/registry-session/tests/fixtures/pass-release-forbidden-headers.json'), 'utf8'))
  const passes = createCallPasses()
  const door = await startCallListener({ passes, log() {} })
  t.after(() => door.close())
  const declarationDigest = 'd'.repeat(64)
  const pass = passes.mint({
    owner: 'actor', functionName: 'draft', callId: 'f'.repeat(32), products: ['records'],
    declarationDigest, deadline: performance.now() + 10_000,
    forward: async (_request, response) => { response.writeHead(204).end() },
  })
  const release = headers => fetch(door.origin + '/registry-call-pass', {
    method: 'DELETE', headers: { authorization: 'Bearer ' + pass, ...headers },
  })
  const swap = () => fetch(door.origin + '/products/records/v1/records', {
    headers: { authorization: 'Bearer ' + pass, 'registry-function-authority': 'caller',
      'registry-declaration-digest': declarationDigest },
  })
  for (const [name, value] of forbidden) {
    const answer = await release({ [name]: value })
    assert.deepEqual([answer.status, answer.headers.get('registry-session-answer'),
      answer.headers.get('cache-control')], [403, '1', 'no-store'], name)
    assert.equal((await answer.json()).code, 'session.refused', name)
    assert.equal((await swap()).status, 204, name)
  }
  assert.equal((await release({})).status, 204)
  const ended = await swap()
  assert.equal(ended.status, 403)
  assert.equal((await ended.json()).code, 'session.call-ended')
})

test('the preview checks the declaration digest and one explicit authority like Session', async t => {
  const passes = createCallPasses()
  const door = await startCallListener({ passes, log() {} })
  t.after(() => door.close())
  const declarationDigest = 'd'.repeat(64)
  let forwarded = 0
  const mint = digest => passes.mint({ owner: 'actor', functionName: 'draft', callId: 'f'.repeat(32),
    products: ['records'], declarationDigest: digest, deadline: performance.now() + 3000,
    forward: async (_request, response) => { forwarded++; response.writeHead(204).end() },
  })
  const call = (pass, headers) => new Promise((resolve, reject) => {
    const swap = request(door.origin + '/products/records/v1/records', {
      headers: ['host', new URL(door.origin).host, 'authorization', 'Bearer ' + pass, ...headers.flat()],
    }, async response => {
      try {
        const text = await Array.fromAsync(response)
        resolve(new Response(text.length ? Buffer.concat(text) : null, { status: response.statusCode, headers: response.headers }))
      } catch (error) {
        reject(error)
      }
    })
    swap.on('error', reject).end()
  })
  const answer = async (response, expected) => {
    assert.equal(response.status, expected[0])
    assert.deepEqual([response.status, response.headers.get('registry-session-answer'), (await response.json()).code], expected)
  }
  const pass = mint(declarationDigest)
  const wanted = ['registry-declaration-digest', declarationDigest]
  const authority = ['registry-function-authority', 'caller']
  const mismatch = [409, '1', 'session.declaration-mismatch']
  const refused = [403, '1', 'session.refused']
  for (const headers of [
    [authority],
    [authority, ['registry-declaration-digest', 'bad digest']],
    [authority, wanted, wanted],
    [authority, ['registry-declaration-digest', 'a'.repeat(64)]],
  ]) {
    const response = await call(pass, headers)
    await answer(response, mismatch)
  }
  await answer(await call(pass, [wanted]), refused)
  await answer(await call(pass, [wanted, authority, authority]), refused)
  await answer(await call(mint(undefined), [wanted, authority]), mismatch)
  assert.equal(forwarded, 0)

  for (const headers of [
    [],
    [['registry-bundle-digest', 'audit-metadata-only']],
    [['registry-bundle-digest', 'b'.repeat(64)], ['registry-bundle-digest', 'c'.repeat(64)]],
  ]) {
    const response = await call(pass, [authority, wanted, ...headers])
    assert.equal(response.status, 204)
  }
  assert.equal(forwarded, 3)
})

test('the preview pass door charges the person once, on the first service swap', async t => {
  const calls = []
  const passes = createCallPasses({ serviceCallsPerPerson: { requestsPerMinute: 1, burst: 1 } })
  const door = await startCallListener({ passes, log() {} })
  t.after(() => door.close())
  const declarationDigest = 'd'.repeat(64)
  const mint = person => passes.mint({
    owner: person ?? 'machine', person, functionName: 'draft', callId: 'f'.repeat(32), deadline: performance.now() + 3000,
    products: ['caller-registry'], serviceProducts: ['records'], declarationDigest,
    forward: (_request, response, product, _path, _query, authority) => {
      calls.push([product, authority])
      response.writeHead(204).end()
      return Promise.resolve()
    },
  })
  const swap = (pass, product, authority = 'service', digest = declarationDigest) => fetch(door.origin + '/products/' + product + '/v1/records', {
    headers: { authorization: 'Bearer ' + pass, 'registry-function-authority': authority,
      'registry-declaration-digest': digest, 'registry-bundle-digest': 'b'.repeat(64) },
  })
  const first = mint('person')
  const second = mint('person')
  assert.equal((await swap(first, 'wrong')).status, 403)
  assert.equal((await swap(first, 'records', 'service', 'e'.repeat(64))).status, 409)
  assert.equal((await swap(first, 'caller-registry', 'caller')).status, 204)
  assert.equal((await swap(first, 'records')).status, 204)
  assert.equal((await swap(first, 'records')).status, 204)
  const limited = await swap(second, 'records')
  assert.deepEqual([limited.status, (await limited.json()).code, limited.headers.get('retry-after'),
    limited.headers.get('registry-session-answer'), limited.headers.get('cache-control')],
  [429, 'session.rate-limited', '60', '1', 'no-store'])
  assert.equal((await swap(mint('another-person'), 'records')).status, 204)
  assert.equal((await swap(mint(undefined), 'records')).status, 204)
  assert.deepEqual(calls, [['caller-registry', 'caller'], ['records', 'service'], ['records', 'service'],
    ['records', 'service'], ['records', 'service']])
})

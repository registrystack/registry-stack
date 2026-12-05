import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { isAbsolute, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { parse } from 'yaml'
import { actorGatewayOptions, compileRoutes, startPreviewGateway } from '../gateway.mjs'
import { deployments } from './route-parity-fixtures.mjs'

const root = fileURLToPath(new URL('../../../../', import.meta.url))
const examples = join(root, 'products/platform/examples/service-previews')
const reference = join(root, 'deploy/examples/business-registration')
const sampleId = '00000000-0000-4000-8000-000000000001'
const caseworkOpenApi = join(root, 'products/casework/generated/registry-casework.openapi.json')
// Where the test's Session file says Casework is for sender routes. Nothing
// listens there: the checked assembly and inventory need no running peer.
const senderPort = 8122
const caseworkPeer = 'http://127.0.0.1:8599/'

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

// The routes the session service sends itself, with the reviewer's source
// pair, against the routes the preview gateway sends with the actor's pair.
function assertSenderParity(development, deployed) {
  const local = new Set(development)
  const production = new Set(deployed)
  const developmentExtra = [...local].filter(key => !production.has(key)).sort()
  const deploymentExtra = [...production].filter(key => !local.has(key)).sort()
  assert(developmentExtra.length === 0 && deploymentExtra.length === 0,
    'Sender route parity failed\nPreview only: ' + developmentExtra.join(', ') +
    '\nSession only: ' + deploymentExtra.join(', '))
}

for (const [label, change, message] of [
  ['dropped', routes => routes.slice(1), /Session only: GET \/registry\/casework\/v1\/review-tasks/u],
  ['added', routes => [...routes, 'POST /registry/casework/v1/review-tasks/{taskId}/release'], /Preview only: POST .*\/release/u],
]) {
  test('sender route parity reports a ' + label + ' preview shape', () => {
    const routes = ['GET /registry/casework/v1/review-tasks', 'GET /registry/casework/v1/review-tasks/{taskId}']
    assertSenderParity(routes, routes)
    assert.throws(() => assertSenderParity(change(routes), routes), message)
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

// A Casework module bound to a current-source project: the service sends the
// source-pair routes itself, from its own sender listener.
function pairModule(runtime, moduleId) {
  const module = runtime.modules.find(candidate => candidate.id === moduleId)
  assert(module && module.product === 'casework', 'Missing Casework module ' + moduleId)
  module.sourcePair = {
    sourceAudience: 'person',
    sourceProfiles: Object.fromEntries(module.signIns.map(kind => [kind, 'permit-reader'])),
    peer: caseworkPeer,
    peerTransport: 'controlled-loopback',
  }
  runtime.senderListener = '127.0.0.1:' + senderPort
  runtime.gateway.service.senderPort = senderPort
}

async function deployedRoutes(scratch, deployment) {
  const binary = process.env.REGISTRY_SESSION_BIN ?? join(root, 'target/debug/registry-session')
  assert(isAbsolute(binary), 'Use an absolute REGISTRY_SESSION_BIN path.')

  let runtimePath = join(reference, 'session.yaml')
  const runtime = parse(await readFile(runtimePath, 'utf8'))
  if (!deployment.reference) {
    runtime.modules = deployment.modules.map(({ id, product, prefix, rewrite }) => ({
      id, product, prefix, signIns: ['registrar'],
      audience: product === 'breg' ? 'person' : 'urn:example:' + id,
      upstream: { cluster: id, prefixRewrite: rewrite },
    }))
    if (deployment.sourcePair) pairModule(runtime, deployment.sourcePair)
    runtimePath = join(scratch, 'session.json')
    await writeFile(runtimePath, JSON.stringify(runtime))
  }

  const assembly = join(scratch, 'envoy.json')
  const inventory = join(scratch, 'inventory.json')
  const session = (...args) => execFileSync(binary, [
    '--runtime-config', runtimePath, 'gateway', 'envoy', '--posture', 'production', ...args,
  ], { encoding: 'utf8' })
  const clusters = [...runtime.modules, ...runtime.pages].map(entry => entry.upstream.cluster)
  const edge = deployment.reference ? parse(await readFile(join(reference, 'edge.yaml'), 'utf8')) : null
  const upstreams = clusters.flatMap((name, index) => {
    if (!edge) return ['--upstream', name + '=127.0.0.1:' + (8100 + 100 * index)]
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
  const [host] = config.static_resources.listeners[0].filter_chains[0].filters[0].typed_config.route_config.virtual_hosts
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
  const senderRoutes = (checked.senderRoutes ?? []).map(sent => {
    assert.equal(sent.module, deployment.sourcePair, 'A sender route belongs to another module.')
    return sent.method + ' ' + sent.path
  })
  return { routes, senderRoutes }
}

// The functions a preview serves, as rstack dev reads them from service.yaml:
// a function with a page caller, or with no callers, is the page's, and one
// with a machine or Coordinator caller and no page caller is Coordinator's
// alone. rstack dev refuses a function with asService.
function servedFunctions(service) {
  const declared = service.functions ?? {}
  assert.ok(typeof declared === 'object' && !Array.isArray(declared), 'Expected service.yaml functions as a mapping.')
  const functions = []
  const coordinatorFunctions = []
  for (const [id, { callers, asService } = {}] of Object.entries(declared)) {
    assert.equal(asService, undefined, 'rstack dev does not serve a function with asService: ' + id)
    if (callers === undefined || callers.page !== undefined) functions.push(id)
    else if (callers.machine !== undefined || callers.coordinator !== undefined) coordinatorFunctions.push(id)
    else assert.fail('Expected a page, machine or coordinator caller: ' + id)
  }
  return { functions, coordinatorFunctions }
}

async function developmentRoutes(t, scratch, name, { sourcePair = false } = {}) {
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
    // rstack dev marks a Casework project bound as a context provider.
    routeProducts: Object.entries(ids).map(([kind, id]) => ({ kind, id, ...(kind === 'casework' && sourcePair ? { sourcePair } : {}) })),
  }

  // The real rstack dev actor inputs are assembled during startup from product
  // grants, credentials and reserved listeners. Use synthetic inputs here so
  // the route check runs without a product or database startup. The probes
  // cover declared routes across actors. Undeclared routes and per-actor
  // authorization are outside this check's scope.
  const observedTargets = []
  const observedPairs = []
  const upstream = createServer((request, response) => {
    observedTargets.push(request.url)
    observedPairs.push(request.headers['registry-source-authorization'] !== undefined)
    // JSON, because a Casework source-pair route passes only a JSON answer.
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
      id, { baseUrl: origin, profile: kind === 'breg' ? actor : null, authorizationFile },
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
      observedPairs.pop()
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
  // The routes the preview sends with the actor's source pair: every Casework
  // route a page could declare, probed through one actor's gateway.
  const senderRoutes = []
  if (sourcePair) {
    const declarable = operations.filter(({ method, path }) => {
      try {
        compileRoutes({ [method.toLowerCase()]: [path] })
        return true
      } catch {
        return false
      }
    })
    const casework = {}
    for (const { method, path } of declarable) (casework[method.toLowerCase()] ??= []).push(path)
    const prober = 'prober'
    const probing = { ...preview, actors: { [prober]: { casework } } }
    const gateway = await startPreviewGateway({
      ...actorOptions(prober, { ...artifact, preview: probing }), application: origin, publicDirectory, preview: probing,
      person: person(prober),
    })
    t.after(() => gateway.close())
    const headers = { origin: gateway.origin, 'registry-client': 'page' }
    for (const { method, path, body } of declarable) {
      const entry = route(method, '/registry/' + ids.casework + path)
      await probe(gateway, headers, entry, path, body, 'probe: ' + describeRoute(entry))
      if (observedPairs.pop()) senderRoutes.push(method + ' ' + entry.path)
    }
  }
  const exceptions = new Map(developmentOnly)
  if (!preview.actors) exceptions.delete('GET /_rstack/actor')
  return { routes, exceptions, senderRoutes }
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
        assert.deepEqual(deployment.senderRoutes, [])
      } finally {
        await rm(scratch, { recursive: true })
      }
    })
  }
})

// permit-review's officer reviews submitted work. Here its Casework project is
// bound as a context provider, as a current-source project is: rstack dev marks
// the Casework route product `sourcePair`, and the deployment gives the Casework
// module a `sourcePair` and the service a sender listener.
test('a current-source Casework module sends the same routes with the source pair in the preview and behind Session', async t => {
  const scratch = await mkdtemp(join(tmpdir(), 'registry-route-parity-'))
  try {
    const deployment = { ...structuredClone(deployments['permit-review']), sourcePair: 'casework' }
    const deployed = await deployedRoutes(scratch, deployment)
    const development = await developmentRoutes(t, scratch, 'permit-review', { sourcePair: true })
    assertRouteParity(development.routes, deployed.routes, development.exceptions)
    assert.equal(deployed.senderRoutes.length, 25)
    assertSenderParity(development.senderRoutes, deployed.senderRoutes)
  } finally {
    await rm(scratch, { recursive: true })
  }
})

test('route parity rejects a seeded extra module in a checked Session inventory', async () => {
  const deployment = structuredClone(deployments['medical-renewal'])
  deployment.modules.push({ id: 'extra', product: 'breg', prefix: '/registry/extra/', rewrite: '/' })
  const scratch = await mkdtemp(join(tmpdir(), 'registry-route-parity-'))
  try {
    await assert.rejects(deployedRoutes(scratch, deployment), {
      message: /Checked Session modules differ/u,
      actual: ['extra', 'functions', 'licences'],
      expected: ['functions', 'licences'],
    })
  } finally {
    await rm(scratch, { recursive: true })
  }
})

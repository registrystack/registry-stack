// Build a service's preview bundle with the client package's own preview
// build, then export it as `rstack dev export-preview` does: the manifest,
// each compiled function and every file below the static output.
//
// REFERENCE_CLIENT_PACKAGE names the installed and built clients/typescript
// package of the same checkout. A stand-in bregctl hands the generator a fixture contract, so the
// build needs no native tools.
import { createHash } from 'node:crypto'
import { chmod, copyFile, cp, mkdir, mkdtemp, readFile, realpath, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'

export const clientPackage = process.env.REFERENCE_CLIENT_PACKAGE


// A test-only function beside permit-review's own, unchanged ones: it lists
// records through the binding's client for permits, which acts as the person who called, so
// a call reaches the stub BReg through the functions door with the call's pass.
const listRecords = `import { defineFunction } from '../../generated/server.js'

export default defineFunction('list-records', async (_request, ctx) => {
  const page = await ctx.asCaller.permits.list('licence', { accessProfile: 'licence-officer' })
  return Response.json({ count: page.items.length }, { headers: { 'Cache-Control': 'no-store' } })
})
`

// The request headers echo-request reports: those a page, its browser or a gateway may send.
export const probeHeaders = [
  'accept', 'authorization', 'content-type', 'cookie', 'idempotency-key', 'if-match', 'origin',
  'proxy-authorization', 'registry-client', 'sec-fetch-site', 'x-forwarded-for', 'x-page', 'x-registry-preview-function',
]

// A test-only page function that answers with the probe headers it was given, and with answer
// headers a browser must not get.
const echoRequest = `import { defineFunction } from '../../generated/server.js'

const probes = ${JSON.stringify(probeHeaders)}

export default defineFunction('echo-request', async request => Response.json(
  Object.fromEntries([...request.headers].filter(([name]) => probes.includes(name))),
  { headers: {
    'Set-Cookie': 'session=function', 'X-Function': 'internal', 'Cache-Control': 'public, max-age=60',
    ETag: '"2"', 'Retry-After': '5', traceparent: '00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01',
  } },
))
`

// A test-only page function that answers with the URL scheme and the last two path segments
// of the module the host loaded it as. Under rstack dev that is its bundle file.
const moduleFile = `import { defineFunction } from '../../generated/server.js'

export default defineFunction('module-file', async () => {
  const url = new URL(import.meta.url)
  return Response.json({ protocol: url.protocol, file: url.pathname.split('/').slice(-2).join('/') })
})
`

// A test-only page function whose error escapes its binding, so each host gives its own 500.
const failAlways = `import { defineFunction } from '../../generated/server.js'

export default defineFunction('fail-always', async () => {
  throw new Error('synthetic failure')
})
`

// A test-only page function that answers with as many bytes as the page asks for, so a call
// can reach the rstack dev gateway's answer limit.
const sizedAnswer = `import { defineFunction } from '../../generated/server.js'

export default defineFunction('sized-answer', async request => {
  const { size, declareLength } = await request.json()
  const headers = new Headers({ 'content-type': 'text/plain' })
  if (declareLength) headers.set('content-length', String(size))
  return new Response('x'.repeat(size), { headers })
})
`

// A test-only page function that answers with the status the page asks for, a Location and,
// where the status allows one, a body.
const redirectAnswer = `import { defineFunction } from '../../generated/server.js'

export default defineFunction('redirect-answer', async request => {
  const { status } = await request.json()
  const body = [204, 205, 304].includes(status) ? null : 'moved'
  return new Response(body, { status, headers: { location: '/elsewhere', 'content-type': 'text/plain' } })
})
`

// A test-only page function that answers with as many bytes as the page asks for, encoded with
// the content codings the page names, so a call reaches the rstack dev gateway's decoding. A
// deflate answer comes without its zlib wrapper when the page asks, random bytes stay about as
// long once encoded, and a corrupt answer is not encoded at all.
const encodedAnswer = `import { defineFunction } from '../../generated/server.js'

export default defineFunction('encoded-answer', async request => {
  const { size, codings, raw, random, corrupt } = await request.json()
  const formats = new Map<string, CompressionFormat>([['gzip', 'gzip'], ['x-gzip', 'gzip'], ['deflate', raw ? 'deflate-raw' : 'deflate']])
  const bytes = new Uint8Array(size)
  if (random) for (let start = 0; start < size; start += 65_536) crypto.getRandomValues(bytes.subarray(start, start + 65_536))
  else bytes.fill(120)
  let body = new Response(bytes).body!
  for (const coding of String(codings).split(',').map(name => name.trim())) {
    const format = formats.get(coding.toLowerCase())
    if (format) body = body.pipeThrough(new CompressionStream(format))
  }
  return new Response(corrupt ? 'not an encoded answer' : body,
    { headers: { 'content-type': 'text/plain', 'content-encoding': codings } })
})
`

// The headers an HTTP client adds of its own accord, which transport-headers reports.
export const transportHeaders = ['accept-encoding', 'accept-language', 'sec-fetch-mode', 'user-agent']

const transportHeadersFunction = `import { defineFunction } from '../../generated/server.js'

const names = ${JSON.stringify(transportHeaders)}

export default defineFunction('transport-headers', async request => Response.json(
  Object.fromEntries([...request.headers].filter(([name]) => names.includes(name))),
))
`

// Test-only page functions whose plan gives them a 1-second timeout. slow-answer returns its
// Response only after the deadline. endless-answer returns at once with a body that sends one
// chunk and never ends by itself: the test ends it through referenceEndAnswer once it has
// seen what the host does, unless the body was cancelled first.
export const deadlineFunctions = ['slow-answer', 'endless-answer']

const slowAnswer = `import { defineFunction } from '../../generated/server.js'

export default defineFunction('slow-answer', async () => {
  await new Promise(resolve => setTimeout(resolve, 1_500))
  return Response.json({ late: true })
})
`

const endlessAnswer = `import { defineFunction } from '../../generated/server.js'

const hooks = globalThis as { referenceEndAnswer?: () => void }

export default defineFunction('endless-answer', async () => new Response(new ReadableStream<Uint8Array>({
  start(controller) {
    controller.enqueue(new TextEncoder().encode('started'))
    hooks.referenceEndAnswer = () => controller.close()
  },
  cancel() {
    delete hooks.referenceEndAnswer
  },
}), { headers: { 'content-type': 'text/plain' } }))
`

const bregctl = `#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == --version ]]; then printf 'bregctl %s\\n' "$REFERENCE_FIXTURE_VERSION"; exit; fi
[[ "$1" == generate && "$2" == openapi && -d "$3" && "$4" == --output ]]
mkdir -p "$5/generated"
cp "$REFERENCE_FIXTURE_OPENAPI" "$5/generated/openapi.json"
`

// permit-review's assess-permit for pages and digest-application for the Coordinator only, plus
// list-records, echo-request, module-file, fail-always, sized-answer, encoded-answer,
// redirect-answer, transport-headers, slow-answer and endless-answer for pages, as one
// exported bundle. list-records declares permits, the one product a function acts on as its
// caller, and a Coordinator may call it too. The plan's product profile is the one
// list-records names, so the functions door that pins it admits the call.
export async function permitReviewBundle(scratch) {
  if (!clientPackage) throw new Error('Set REFERENCE_CLIENT_PACKAGE to the installed and built client package.')
  // The permit-review example beside the client package in the same checkout.
  const permitReview = pathToFileURL(join(clientPackage, '..', '..', 'products', 'platform', 'examples', 'service-previews', 'permit-review') + '/')
  const root = await realpath(await mkdtemp(join(scratch ?? tmpdir(), 'reference-service-')))
  const project = join(root, 'service')
  for (const name of ['assess-permit', 'digest-application']) {
    await cp(new URL('functions/' + name + '/', permitReview), join(project, 'functions', name), { recursive: true })
  }
  for (const [name, source] of [
    ['list-records', listRecords], ['echo-request', echoRequest], ['module-file', moduleFile], ['fail-always', failAlways],
    ['sized-answer', sizedAnswer], ['encoded-answer', encodedAnswer], ['redirect-answer', redirectAnswer],
    ['transport-headers', transportHeadersFunction], ['slow-answer', slowAnswer], ['endless-answer', endlessAnswer],
  ]) {
    await mkdir(join(project, 'functions', name), { recursive: true })
    await writeFile(join(project, 'functions', name, 'index.ts'), source)
  }
  await mkdir(join(project, 'project'))
  await mkdir(join(project, 'web', 'src'), { recursive: true })
  await mkdir(join(project, 'web', 'public'))
  await writeFile(join(project, 'web', 'src', 'page.ts'), 'document.title = "Permit review"\n')
  await writeFile(join(project, 'web', 'public', 'index.html'), '<script src="/app.js"></script>\n')
  await writeFile(join(project, 'web', 'public', 'service.css'), 'body { margin: 0 }\n')
  const service = await readFile(new URL('service.yaml', permitReview))
  await writeFile(join(project, 'service.yaml'), service)

  const compiler = join(root, 'bregctl')
  await writeFile(compiler, bregctl)
  await chmod(compiler, 0o700)
  const { version } = JSON.parse(await readFile(join(clientPackage, 'package.json'), 'utf8'))
  process.env.RSTACK_BREGCTL_BIN = compiler
  process.env.REFERENCE_FIXTURE_VERSION = version
  process.env.REFERENCE_FIXTURE_OPENAPI = join(clientPackage, 'tests', 'fixtures', 'breg-list.openapi.json')

  const { buildPreview } = await import(pathToFileURL(join(clientPackage, 'preview', 'build.mjs')).href)
  const built = join(root, 'built')
  const pageFunctions = ['assess-permit', 'list-records', 'echo-request', 'module-file', 'fail-always', 'sized-answer',
    'encoded-answer', 'redirect-answer', 'transport-headers', ...deadlineFunctions]
  const functions = [...pageFunctions, 'digest-application']
  await buildPreview({
    file: join(project, 'service.yaml'),
    workspaceRoot: root,
    declarationDigest: createHash('sha256').update(service).digest('hex'),
    product: { id: 'permits', member: 'permits', project: join(project, 'project'), audience: 'urn:example:permits', profile: 'licence-officer' },
    ui: { project: join(project, 'web'), output: join(project, 'web', 'dist') },
    functions: Object.fromEntries(functions.map(name => [name, join(project, 'functions', name, 'index.ts')])),
    preview: { page: '/', breg: {}, functions: pageFunctions, coordinatorFunctions: ['digest-application'] },
    functionProducts: Object.fromEntries(functions.map(name => [name, name === 'list-records' ? ['permits'] : []])),
    machineFunctions: ['digest-application', 'list-records'],
    // The service and each function's manifest item, as rstack dev's plan names them.
    serviceId: 'review-a-permit',
    manifestFunctions: functions.map(id => ({
      id, entry: `functions/${id}.mjs`, secrets: [], timeoutSeconds: deadlineFunctions.includes(id) ? 1 : 10,
      bodyBytes: id === 'list-records' ? 32_768 : 1_048_576, concurrency: { perCaller: 8, total: 32 },
    })),
  }, built)

  const bundle = join(root, 'bundle')
  const manifest = JSON.parse(await readFile(join(built, 'manifest.json'), 'utf8'))
  // Exercise deployed bundles whose timeout is present only on each manifest item.
  delete manifest.functionTimeouts
  await mkdir(join(bundle, 'functions'), { recursive: true })
  await writeFile(join(bundle, 'manifest.json'), JSON.stringify(manifest))
  for (const { entry } of manifest.functions) await copyFile(join(built, entry), join(bundle, entry))
  await mkdir(dirname(join(bundle, manifest.staticOutput)), { recursive: true })
  await cp(join(built, manifest.staticOutput), join(bundle, manifest.staticOutput), { recursive: true })
  return { root, bundle, manifest }
}

export function manifestTimeoutsMs(manifest) {
  return Object.fromEntries(manifest.functions.map(({ id, timeoutSeconds }) => [id, timeoutSeconds * 1000]))
}

// A stub BReg that records each call's path, profile and bearer.
export async function stubBreg() {
  const calls = []
  const server = createServer((request, response) => {
    const url = new URL(request.url, 'http://stub')
    calls.push([request.method, url.pathname, url.searchParams.get('accessProfile'), request.headers.authorization ?? null])
    response.writeHead(200, { 'content-type': 'application/json' })
    response.end(JSON.stringify({ items: [], pageInfo: { nextCursor: null } }))
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  return { calls, origin: 'http://127.0.0.1:' + server.address().port, close: () => new Promise(resolve => server.close(resolve)) }
}

// Session's side of a page call, built from the client package's own stand-in for Session's
// wire, preview/call-pass.mjs: the code rstack dev's run uses, so both sides of a parity test
// speak one wire. For each call it mints a pass bound to the function, its declared products,
// its declaration digest and its deadline, and sets the platform headers in place of any
// the page sent. Its functions door admits a live pass only for the function's declared
// products and forwards the call to BReg with the actor's own credential and BReg profile,
// as rstack dev's gateway does, so BReg never sees the pass or anything the page sent.
// Session bounds the live passes one person holds; this stand-in makes many calls in a row,
// some of which no binding releases, so it holds more. It also stays open until each pass it
// minted, or a gateway minted on its passes, is released or past its deadline, so no binding's
// release finds the door closed.
export async function startSession({ manifest, breg, credential, person, passes }) {
  const wire = await import(pathToFileURL(join(clientPackage, 'preview', 'call-pass.mjs')).href)
  const base = passes ?? wire.createCallPasses({ limit: 256 })
  // Each live pass and its deadline. A binding receives its pass within moments of the mint, so
  // its own deadline timer, and the release it then sends, end within a second of the pass's.
  const minted = new Map()
  const store = {
    bootId: base.bootId,
    mint(entry) {
      const pass = base.mint(entry)
      if (pass !== undefined) minted.set(pass, entry.deadline + 1_000)
      return pass
    },
    find: pass => base.find(pass),
    end(pass) {
      base.end(pass)
      minted.delete(pass)
    },
  }
  async function settled() {
    while ([...minted.values()].some(until => performance.now() < until)) await new Promise(resolve => setTimeout(resolve, 50))
  }
  const refusals = []
  const timeoutFor = wire.functionTimeoutFor(manifestTimeoutsMs(manifest))
  const door = await wire.startCallListener({ passes: store, log: message => refusals.push(message) })
  const pageCaller = wire.pageCaller(person)
  const owner = Symbol('session')

  async function forward(request, response, _product, path, rawQuery) {
    const url = new URL(path + (rawQuery ? '?' + rawQuery : ''), breg)
    url.searchParams.set('accessProfile', manifest.product.profile)
    const upstream = await fetch(url, { method: request.method, headers: { authorization: credential }, redirect: 'error' })
    const body = Buffer.from(await upstream.arrayBuffer())
    response.writeHead(upstream.status, { 'content-type': upstream.headers.get('content-type') }).end(body)
  }

  // One page call to a function host at url, as Session's check sends it. A body goes as bytes,
  // so the call carries a content type only when the page sent one.
  function call(url, name, { method = 'POST', headers = {}, body, signal, caller = pageCaller } = {}) {
    const callId = wire.newCallId()
    const timeout = timeoutFor(name)
    const pass = caller === pageCaller ? store.mint({
      owner, functionName: name, callId, products: manifest.functionProducts[name] ?? [],
      declarationDigest: manifest.declarationDigest, deadline: performance.now() + timeout, forward,
    }) : null
    if (pass === undefined) throw new Error('The stand-in Session holds its limit of live passes.')
    const sent = new Headers(headers)
    for (const header of [...sent.keys()]) if (wire.isCallHeader(header)) sent.delete(header)
    if (pass !== null) sent.set(wire.functionCallHeaders.pass, pass)
    else sent.delete("authorization")
    sent.set(wire.functionCallHeaders.id, callId)
    sent.set(wire.functionCallHeaders.timeout, String(timeout))
    sent.set(wire.functionCallHeaders.caller, wire.callerHeader(caller))
    sent.set('traceparent', wire.callTraceparent(callId))
    return fetch(url, {
      method, headers: sent, body: typeof body === 'string' ? Buffer.from(body) : body, signal, redirect: 'manual',
      ...(body instanceof ReadableStream && { duplex: 'half' }),
    })
  }

  return {
    productsUrl: new URL(door.origin).host, passes: store, refusals, call,
    close: async () => {
      await settled()
      await door.close()
    },
  }
}

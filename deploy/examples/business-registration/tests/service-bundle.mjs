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
import { deterministicBytes, rawHttpRequest } from './raw-http.mjs'

export { deterministicBytes }

export const clientPackage = process.env.REFERENCE_CLIENT_PACKAGE


// Keep page and machine handler parity independent of the product preview projects.
const handleAssessment = String.raw`import { defineFunction } from '../../generated/server.js'

type Assessment = 'standard' | 'conditions'

function assess(activity: string, site: string): Assessment {
  const text = (activity + ' ' + site).toLowerCase()
  return /\bnight\b|\broad\b/u.test(text) ? 'conditions' : 'standard'
}

function bounded(value: unknown, maximumLength: number) {
  if (typeof value !== 'string') return undefined
  const text = value.trim()
  return text.length > 0 && text.length <= maximumLength ? text : undefined
}

function answer(body: object, status: number) {
  return Response.json(body, { status, headers: { 'Cache-Control': 'no-store' } })
}

async function handleAssessment(request: Request) {
  if (request.method !== 'POST') return answer({ message: 'Send a POST request.' }, 405)
  let submitted: { activity?: unknown; site?: unknown } | null
  try {
    submitted = await request.json()
  } catch {
    return answer({ message: 'Send the application details as JSON.' }, 400)
  }
  const activity = bounded(submitted?.activity, 160)
  const site = bounded(submitted?.site, 160)
  if (!activity || !site) return answer({ message: 'Send an activity and a site.' }, 400)
  return answer({ assessment: assess(activity, site) }, 200)
}

export default defineFunction('assess-permit', async (request) => handleAssessment(request))
`

const handleDigest = String.raw`import { defineFunction } from '../../generated/server.js'

function bounded(value: unknown, maximumLength: number) {
  return typeof value === 'string' && value.length > 0 && value.length <= maximumLength ? value : undefined
}

function answer(body: object, status: number) {
  return Response.json(body, { status, headers: { 'Cache-Control': 'no-store' } })
}

async function digestApplication(applicationId: string, revisionId: string, activity: string, site: string) {
  const canonical = new TextEncoder().encode(JSON.stringify([applicationId, revisionId, activity, site]))
  const bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', canonical))
  return 'sha256:' + Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('')
}

async function handleDigest(request: Request) {
  if (request.method !== 'POST') return answer({ message: 'Send a POST request.' }, 405)
  let submitted: Record<string, unknown> | null
  try {
    submitted = await request.json()
  } catch {
    return answer({ message: 'Send the application content as JSON.' }, 400)
  }
  const applicationId = bounded(submitted?.applicationId, 64)
  const revisionId = bounded(submitted?.revisionId, 64)
  const activity = bounded(submitted?.activity, 160)
  const site = bounded(submitted?.site, 160)
  if (!applicationId || !revisionId || !activity || !site) {
    return answer({ message: 'Send the application ID, revision, activity and site.' }, 400)
  }
  return answer({ digest: await digestApplication(applicationId, revisionId, activity, site) }, 200)
}

export default defineFunction('digest-application', async (request) => handleDigest(request))
`

// List records through the binding's client for permits, which acts as the person who called, so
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

export const defaultBodyBytes = 1_048_576

// A test-only page function that answers with as many bytes as the page asks for, so a call
// can exercise large downloads with and without a declared Content-Length on both hosts.
const sizedAnswer = `import { defineFunction } from '../../generated/server.js'

export default defineFunction('sized-answer', async request => {
  const { size, declareLength } = await request.json()
  const headers = new Headers({ 'content-type': 'text/plain' })
  if (declareLength) headers.set('content-length', String(size))
  return new Response('x'.repeat(size), { headers })
})
`

const fillSeededBytes = `function fillSeededBytes(bytes: Uint8Array, seed: number) {
  let state = seed >>> 0
  for (let index = 0; index < bytes.length; index++) {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0
    bytes[index] = state >>> 24
  }
}`

// Repeat a 64 KiB block (one complete member for gzip) to state the wire length
// without buffering 64 MiB. Seeded bytes keep the gzip download large too.
const largeDownload = `import { defineFunction } from '../../generated/server.js'

${fillSeededBytes}

export default defineFunction('large-download', async request => {
  const headers = new Headers({ 'content-type': 'application/octet-stream' })
  let block = new Uint8Array(65_536)
  fillSeededBytes(block, 0x3002)
  if (request.headers.get('accept-encoding') === 'gzip') {
    headers.set('content-encoding', 'gzip')
    const encoded = new Response(block).body!.pipeThrough(new CompressionStream('gzip'))
    block = new Uint8Array(await new Response(encoded).arrayBuffer())
  }
  let remaining = 1024
  headers.set('content-length', String(remaining * block.length))
  return new Response(new ReadableStream<Uint8Array>({
    pull(controller) {
      controller.enqueue(block)
      if (--remaining === 0) controller.close()
    },
  }), { headers })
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

// The exact wire bytes encoded-answer produces for a deterministic request.
export async function deterministicEncodedPayload({ size = 0, codings, raw = false, seed, corrupt = false }) {
  if (corrupt) return Buffer.from('not an encoded answer')
  const formats = new Map([['gzip', 'gzip'], ['x-gzip', 'gzip'], ['deflate', raw ? 'deflate-raw' : 'deflate']])
  let body = new Response(deterministicBytes(size, seed)).body
  for (const coding of String(codings).split(',').map(name => name.trim())) {
    const format = formats.get(coding.toLowerCase())
    if (format) body = body.pipeThrough(new CompressionStream(format))
  }
  return Buffer.from(await new Response(body).arrayBuffer())
}

// A test-only page function that answers with bytes encoded under the content codings the page
// names. A deflate answer comes without its zlib wrapper when requested, a seed produces
// deterministic incompressible bytes, random bytes stay about as long once encoded, a corrupt
// answer is not encoded at all, unknownOutcome registers post-response work so the binding marks
// status >= 400 answers with registry-function-outcome: unknown, and authorOutcome attempts to
// set registry-function-outcome from handler code.
const encodedAnswer = `import { defineFunction } from '../../generated/server.js'

${fillSeededBytes}

export default defineFunction('encoded-answer', async (request, ctx) => {
  const { size = 0, codings, raw, random, seed, corrupt, status = 200, unknownOutcome, authorOutcome, contentType } = await request.json()
  if (unknownOutcome) ctx.afterResponse(Promise.resolve())
  const headers: Record<string, string> = { 'content-type': contentType ?? 'text/plain', 'content-encoding': codings }
  if (authorOutcome !== undefined) headers['registry-function-outcome'] = authorOutcome
  if (corrupt) return new Response('not an encoded answer', { status, headers })
  const formats = new Map<string, CompressionFormat>([['gzip', 'gzip'], ['x-gzip', 'gzip'], ['deflate', raw ? 'deflate-raw' : 'deflate']])
  const bytes = new Uint8Array(size)
  if (seed !== undefined) {
    fillSeededBytes(bytes, seed)
  } else if (random) {
    for (let start = 0; start < size; start += 65_536) crypto.getRandomValues(bytes.subarray(start, start + 65_536))
  } else {
    bytes.fill(120)
  }
  let body = new Response(bytes).body!
  for (const coding of String(codings).split(',').map(name => name.trim())) {
    const format = formats.get(coding.toLowerCase())
    if (format) body = body.pipeThrough(new CompressionStream(format))
  }
  return new Response(body, { status, headers })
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
// chunk and never ends by itself. After seeing the bytes, the test can write more through
// referenceWriteAnswer and close or fail through referenceEndAnswer unless cancelled first.
export const deadlineFunctions = ['slow-answer', 'endless-answer', 'webhook-slow']

// Test-only functions only a webhook calls. webhook-delivery answers with what of a verified
// delivery reaches its handler: the caller, the delivery context the binding reads, its public
// path, its body and those of the probe headers it was given. webhook-slow answers only
// after its 1-second deadline.
export const webhookProbeHeaders = [
  'authorization', 'content-type', 'cookie', 'idempotency-key', 'registry-call-key', 'registry-call-webhook-event',
  'registry-call-webhook-received-at', 'webhook-id', 'webhook-signature', 'webhook-timestamp', 'x-provider-extra',
]
export const webhookFunctions = ['webhook-delivery', 'webhook-slow']

const webhookDelivery = `import { defineFunction } from '../../generated/server.js'

const probes = ${JSON.stringify(webhookProbeHeaders)}

export default defineFunction('webhook-delivery', async (request, ctx) => Response.json({
  caller: ctx.caller,
  webhook: ctx.webhook && { ...ctx.webhook, receivedAt: ctx.webhook.receivedAt.toISOString() },
  path: new URL(request.url).pathname,
  body: await request.text(),
  headers: Object.fromEntries([...request.headers].filter(([name]) => probes.includes(name))),
}))
`

const webhookSlow = `import { defineFunction } from '../../generated/server.js'

export default defineFunction('webhook-slow', async () => {
  await new Promise(resolve => setTimeout(resolve, 1_500))
  return new Response('late')
})
`

// A test-only page function over the service store's one collection: it writes an entry, reads
// it back, replaces it on its version, then tries a conflicting update and a conflicting delete
// on the version it already replaced, and reads what is left.
const storeNotes = `import { defineFunction } from '../../generated/server.js'

export default defineFunction('store-notes', async (request, ctx) => {
  const { key } = await request.json()
  const notes = ctx.store.notes
  const created = await notes.put(key, { text: 'first' })
  if (created === null) throw new Error('An unconditional put gave no version.')
  const read = await notes.get(key)
  const updated = await notes.put(key, { text: 'second' }, { ifVersion: created })
  const conflict = await notes.put(key, { text: 'stale' }, { ifVersion: created })
  const conflictingDelete = await notes.delete(key, { ifVersion: created })
  const absent = await notes.put(key, { text: 'again' }, { ifAbsent: true })
  const final = await notes.get(key)
  return Response.json({ created, read, updated, conflict, conflictingDelete, absent, final })
})
`

const slowAnswer = `import { defineFunction } from '../../generated/server.js'

export default defineFunction('slow-answer', async () => {
  await new Promise(resolve => setTimeout(resolve, 1_500))
  return Response.json({ late: true })
})
`

// Each stream has one second to start. The idle and total streams write one
// chunk then stay silent, with the shorter limit deciding which clock cuts the body.
const clockStreams = {
  'silent-stream': { idleSeconds: 2, maximumSeconds: 4, productCalls: false },
  'idle-stream': { idleSeconds: 2, maximumSeconds: 4, productCalls: false },
  'total-stream': { idleSeconds: 4, maximumSeconds: 2, productCalls: false },
  'late-product-stream': { idleSeconds: 4, maximumSeconds: 5, productCalls: false },
  'late-product-stream-opt-in': { idleSeconds: 4, maximumSeconds: 5, productCalls: true },
}

// Return the Response immediately but never supply its first byte.
const silentStream = `import { defineFunction } from '../../generated/server.js'

export default defineFunction('silent-stream', async () => new Response(new ReadableStream<Uint8Array>()))
`

// Start the answer while the pass is live, then report the client's result
// through the same stream after the one-second first-byte deadline.
const lateProductStream = (name, { member, recordType, profile }) => `import { defineFunction } from '../../generated/server.js'

export default defineFunction('${name}', async (_request, ctx) => {
  const encoder = new TextEncoder()
  return new Response(new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(encoder.encode('started'))
    },
    async pull(controller) {
      await new Promise(resolve => setTimeout(resolve, 1_100))
      try {
        const page = await ctx.asCaller.${member}.list('${recordType}', { accessProfile: '${profile}' })
        controller.enqueue(encoder.encode('count: ' + page.items.length))
      } catch (error) {
        if (!(error instanceof Error && 'status' in error && 'code' in error)) throw error
        controller.enqueue(encoder.encode(error.status + ' ' + error.code))
      }
      controller.close()
    },
  }))
})
`

// Put the write time on the wire so a caller can measure delivery across processes.
const sseAnswer = `import { defineFunction } from '../../generated/server.js'

export default defineFunction('sse-answer', async () => {
  const encoder = new TextEncoder()
  let timer: ReturnType<typeof setInterval>
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      let count = 0
      timer = setInterval(() => {
        count++
        controller.enqueue(encoder.encode('data: ' + count + ' ' + Date.now() + '\\n\\n'))
        if (count === 20) {
          clearInterval(timer)
          controller.close()
        }
      }, 1_000)
    },
    cancel() {
      clearInterval(timer)
    },
  })
  return new Response(body, { headers: { 'content-type': 'text/event-stream' } })
})
`

// Both disconnect fixtures use one slot and a ten-second timeout. Only disconnect-stream
// declares streaming, so its body can outlive that timeout.
const endlessAnswer = name => `import { defineFunction } from '../../generated/server.js'

const hooks = globalThis as {
  referenceWriteAnswer?: (bytes: Uint8Array) => void
  referenceEndAnswer?: (error?: Error) => void
  referenceAnswerStarted?: (signal: AbortSignal) => void
  referenceAnswerCancelled?: () => void
}

function clearAnswer() {
  delete hooks.referenceWriteAnswer
  delete hooks.referenceEndAnswer
}

export default defineFunction('${name}', async (_request, ctx) => new Response(new ReadableStream<Uint8Array>({
  start(controller) {${name === 'disconnect-stream' ? `
    ctx.log.info('stream started')
    ctx.signal.addEventListener('abort', () => {
      if (ctx.signal.reason?.name !== 'TimeoutError') ctx.log.info('signal aborted')
    }, { once: true })` : ''}
    controller.enqueue(new TextEncoder().encode('started'))
    hooks.referenceWriteAnswer = bytes => controller.enqueue(bytes)
    hooks.referenceEndAnswer = error => {
      clearAnswer()
      if (error) controller.error(error)
      else controller.close()
    }
    hooks.referenceAnswerStarted?.(ctx.signal)
  },
  cancel() {${name === 'disconnect-stream' ? `
    ctx.log.info('stream cancelled')` : ''}
    clearAnswer()
    hooks.referenceAnswerCancelled?.()
  },
}), { headers: { 'content-type': 'text/plain' } }))
`

function functionLimits(id) {
  return {
    timeoutSeconds: id === 'sse-answer' ? 2 : (deadlineFunctions.includes(id) || clockStreams[id]) ? 1 : 10,
    ...(clockStreams[id] && { stream: clockStreams[id] }),
    ...(['sse-answer', 'disconnect-stream'].includes(id)
      ? { stream: { idleSeconds: 30, maximumSeconds: 60, productCalls: false } }
      : {}),
    bodyBytes: id === 'list-records' ? 32_768 : defaultBodyBytes,
    concurrency: ['disconnect-answer', 'disconnect-stream'].includes(id) ? { perCaller: 1, total: 1 } : { perCaller: 8, total: 32 },
  }
}

async function writeFunction(project, name, source) {
  const directory = join(project, 'functions', name)
  await mkdir(directory, { recursive: true })
  await writeFile(join(directory, 'index.ts'), source)
}

function streamFixtures(product) {
  return [
    ['large-download', largeDownload],
    ['disconnect-stream', endlessAnswer('disconnect-stream')],
    ['sse-answer', sseAnswer],
    ['silent-stream', silentStream],
    ['idle-stream', endlessAnswer('idle-stream')],
    ['total-stream', endlessAnswer('total-stream')],
    ['late-product-stream', lateProductStream('late-product-stream', product), [product.id]],
    ['late-product-stream-opt-in', lateProductStream('late-product-stream-opt-in', product), [product.id]],
    ['endless-answer', endlessAnswer('endless-answer')],
  ]
}

async function writeStreamFunctions(project, fixtures) {
  const functions = {}
  for (const [name, source, asCaller] of fixtures) {
    await writeFunction(project, name, source)
    functions[name] = { limits: functionLimits(name), ...(asCaller && { asCaller }) }
  }
  return functions
}

const businessStreams = streamFixtures({
  id: 'businesses', member: 'businesses', recordType: 'business', profile: 'business-registrar',
})
export const businessStreamNames = businessStreams.map(([name]) => name)

// Add the parity cases to a disposable business preview before its caller writes service.yaml.
export async function stageStreamFunctions(preview, service) {
  const streams = await writeStreamFunctions(preview, businessStreams)
  for (const [name, declaration] of Object.entries(streams)) {
    service.functions[name] = { ...declaration, callers: { page: { roles: ['registrar'] } } }
  }
}

const bregctl = `#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == --version ]]; then printf 'bregctl %s\\n' "$REFERENCE_FIXTURE_VERSION"; exit; fi
[[ "$1" == generate && "$2" == openapi && -d "$3" && "$4" == --output ]]
mkdir -p "$5/generated"
cp "$REFERENCE_FIXTURE_OPENAPI" "$5/generated/openapi.json"
`

// Test assess-permit for pages and digest-application for machine clients only, plus
// list-records, echo-request, module-file, fail-always, sized-answer, large-download, encoded-answer,
// redirect-answer, transport-headers, slow-answer, sse-answer, endless-answer, disconnect-answer, disconnect-stream,
// silent-stream, idle-stream, total-stream and both late product streams for pages, and webhook-delivery and
// webhook-slow for a webhook caller only, as one exported bundle. With store, it also declares the service
// store's one collection, notes, which the page function store-notes lists.
// list-records and the late product streams declare permits, the one product a function acts on as its
// caller. A machine client may call list-records too. These functions name the plan's product profile
// so the functions door that pins it admits a call with a live pass.
export async function permitReviewBundle(scratch, { store = false } = {}) {
  if (!clientPackage) throw new Error('Set REFERENCE_CLIENT_PACKAGE to the installed and built client package.')
  const root = await realpath(await mkdtemp(join(scratch ?? tmpdir(), 'reference-service-')))
  const project = join(root, 'service')
  for (const [name, source] of [
    ['assess-permit', handleAssessment], ['digest-application', handleDigest],
    ['list-records', listRecords], ['echo-request', echoRequest], ['module-file', moduleFile], ['fail-always', failAlways],
    ['sized-answer', sizedAnswer], ['encoded-answer', encodedAnswer], ['redirect-answer', redirectAnswer],
    ['transport-headers', transportHeadersFunction], ['slow-answer', slowAnswer],
    ['disconnect-answer', endlessAnswer('disconnect-answer')],
    ['webhook-delivery', webhookDelivery], ['webhook-slow', webhookSlow],
    ...store ? [['store-notes', storeNotes]] : [],
  ]) {
    await writeFunction(project, name, source)
  }
  const product = { id: 'permits', member: 'permits', project: join(project, 'project'), audience: 'urn:example:permits', profile: 'licence-officer' }
  const streams = await writeStreamFunctions(project, streamFixtures({ ...product, recordType: 'licence' }))
  await mkdir(join(project, 'project'))
  await mkdir(join(project, 'web', 'src'), { recursive: true })
  await mkdir(join(project, 'web', 'public'))
  await writeFile(join(project, 'web', 'src', 'page.ts'), 'document.title = "Permit review"\n')
  await writeFile(join(project, 'web', 'public', 'index.html'), '<script src="/app.js"></script>\n')
  await writeFile(join(project, 'web', 'public', 'service.css'), 'body { margin: 0 }\n')
  const service = 'service: { publicService: review-a-permit }\n'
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
    'encoded-answer', 'redirect-answer', 'transport-headers', 'disconnect-answer', 'slow-answer', ...Object.keys(streams),
    ...store ? ['store-notes'] : []]
  const functions = [...pageFunctions, 'digest-application', ...webhookFunctions]
  await buildPreview({
    file: join(project, 'service.yaml'),
    workspaceRoot: root,
    declarationDigest: createHash('sha256').update(service).digest('hex'),
    product,
    ui: { project: join(project, 'web'), output: join(project, 'web', 'dist') },
    functions: Object.fromEntries(functions.map(name => [name, join(project, 'functions', name, 'index.ts')])),
    preview: {
      page: '/', breg: {}, functions: pageFunctions, machineOnlyFunctions: ['digest-application'], webhookFunctions,
    },
    ...store && { store: { collections: ['notes'] } },
    functionProducts: Object.fromEntries(functions.map(name => [name,
      name === 'list-records' ? [product.id] : streams[name]?.asCaller ?? []])),
    machineFunctions: ['digest-application', 'list-records'],
    // The service and each function's manifest item, as rstack dev's plan names them.
    serviceId: 'review-a-permit',
    manifestFunctions: functions.map(id => ({
      id, entry: `functions/${id}.mjs`, secrets: [],
      ...(streams[id]?.limits ?? functionLimits(id)),
      ...id === 'store-notes' && { store: ['notes'] },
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

// The caller Session's webhook check names for every verified delivery.
export const webhookCaller = Object.freeze({ kind: 'service', via: 'webhook', role: null, clientId: 'webhook' })

// The request headers Session's check has Envoy remove from a machine or webhook call before
// it reaches the function host, as the wire module of the registry-session crate names them.
const serviceCallRemoves = [
  'authorization', 'cookie', 'registry-run-id', 'registry-run-step', 'registry-run-attempt', 'registry-run-timeout',
  'registry-acting-for', 'registry-acting-for-actor', 'txn-token',
]

// Session's side of a page call, built from the client package's own stand-in for Session's
// wire, preview/call-pass.mjs: the code rstack dev's run uses, so both sides of a parity test
// speak one wire. For each call it mints a pass bound to the function, its declared products,
// its declaration digest and its deadline, and sets the platform headers in place of any
// the page sent. Its functions door admits a live pass only for the function's declared
// products and forwards the call to BReg with the actor's own credential and BReg profile,
// as rstack dev's gateway does, so BReg never sees the pass or anything the page sent.
// Session bounds the live passes one person holds; this stand-in makes many calls in a row,
// some of which no binding releases, so it holds more. It also stays open until each pass it
// minted, or a gateway minted on its passes, is released or past its call bound, so no binding's
// release finds the door closed.
export async function startSession({ manifest, breg, credential, person, passes }) {
  const wire = await import(pathToFileURL(join(clientPackage, 'preview', 'call-pass.mjs')).href)
  const base = passes ?? wire.createCallPasses({ limit: 256 })
  // Wait for a stream's release through its call bound, even after its pass expires.
  // For a plain call allow a second for the binding's deadline timer and release.
  const minted = new Map()
  const store = {
    bootId: base.bootId,
    mint(entry) {
      const pass = base.mint(entry)
      if (pass !== undefined) minted.set(pass, entry.callBound ?? entry.deadline + 1_000)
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
  // The caller of a person's page call as Session names it (CALL_CALLER_HEADER in its wire
  // module), with no sign-in claims.
  const pageCaller = Object.freeze({
    kind: 'person', via: 'page',
    person: { subject: person.subject, issuer: person.issuer, signInKind: person.signInKind, claims: {} },
  })
  const owner = Symbol('session')

  async function forward(request, response, _product, path, rawQuery) {
    const url = new URL(path + (rawQuery ? '?' + rawQuery : ''), breg)
    url.searchParams.set('accessProfile', manifest.product.profile)
    const upstream = await fetch(url, { method: request.method, headers: { authorization: credential }, redirect: 'error' })
    const body = Buffer.from(await upstream.arrayBuffer())
    response.writeHead(upstream.status, { 'content-type': upstream.headers.get('content-type') }).end(body)
  }

  // A webhook delivery's call names its verified event and when Session received it, and its
  // pass reaches no product as a caller.
  function prepareCall(name, headers, caller = pageCaller, webhook) {
    const callId = wire.newCallId()
    const timeout = timeoutFor(name)
    const stream = manifest.functions.find(item => item.id === name)?.stream
    const admittedAt = performance.now()
    const deadline = admittedAt + timeout
    const streamDeadline = stream ? admittedAt + stream.maximumSeconds * 1_000 : deadline
    const pass = caller === pageCaller || webhook ? store.mint({
      owner, functionName: name, callId, products: webhook ? [] : manifest.functionProducts[name] ?? [],
      declarationDigest: manifest.declarationDigest, forward,
      deadline: stream?.productCalls === true ? streamDeadline : deadline,
      ...(stream && { callBound: streamDeadline + 2_000 }),
    }) : null
    if (pass === undefined) throw new Error('The stand-in Session holds its limit of live passes.')
    const sent = new Headers(headers)
    for (const header of [...sent.keys()]) if (wire.isCallHeader(header)) sent.delete(header)
    if (pass !== null) sent.set(wire.functionCallHeaders.pass, pass)
    if (caller !== pageCaller) for (const header of serviceCallRemoves) sent.delete(header)
    if (webhook) {
      sent.set('registry-call-key', 'webhook:' + webhook.event)
      sent.set('registry-call-webhook-event', webhook.event)
      sent.set('registry-call-webhook-received-at', webhook.receivedAt)
    }
    sent.set(wire.functionCallHeaders.id, callId)
    sent.set(wire.functionCallHeaders.timeout, String(timeout))
    sent.set(wire.functionCallHeaders.caller, wire.callerHeader(caller))
    sent.set('traceparent', wire.callTraceparent(callId))
    return sent
  }

  // One page call to a function host at url, as Session's check sends it. A body goes as bytes,
  // so the call carries a content type only when the page sent one.
  function call(url, name, { method = 'POST', headers = {}, body, signal, caller = pageCaller, webhook } = {}) {
    const sent = prepareCall(name, headers, caller, webhook)
    return fetch(url, {
      method, headers: sent, body: typeof body === 'string' ? Buffer.from(body) : body, signal, redirect: 'manual',
      ...(body instanceof ReadableStream && { duplex: 'half' }),
    })
  }

  // One page call sent over node:http so neither Accept-Encoding nor response Content-Encoding
  // is altered by fetch.
  function rawCall(url, name, { method = 'POST', headers = {}, body = '', caller = pageCaller, webhook } = {}) {
    const sent = prepareCall(name, headers, caller, webhook)
    return rawHttpRequest(url, { method, headers: Object.fromEntries(sent), body })
  }

  // Session's local check, as rstack dev's gateway asks it: the signed-in person is the page's
  // one actor, and each page function call it admits carries the call headers prepareCall sets,
  // with a pass from this stand-in's store. A pass the gateway gives back ends here.
  function gatewaySession() {
    const callHeader = name => wire.isCallHeader(name) || name === 'traceparent'
    return {
      async actor() { return { kind: 'actor', actor: person.signInKind } },
      async check({ target }) {
        const name = /^\/api\/functions\/([a-z][a-z0-9_-]*)(?:[/?]|$)/u.exec(target)?.[1]
        if (name === undefined) return { kind: 'allow', headers: new Headers() }
        return { kind: 'allow', headers: new Headers([...prepareCall(name, {})].filter(([header]) => callHeader(header))) }
      },
      callActor: () => person.signInKind,
      // prepareCall already gives a stream with product calls its whole pass.
      extendStreamPass() {},
      async release(pass) {
        if (typeof pass === 'string' && store.find(pass) !== undefined) store.end(pass)
        return true
      },
    }
  }

  // Session's webhook check and pass release listener, as rstack dev's Session gateway reaches
  // them: each delivery to a function is admitted under its webhook-id as its event, received at
  // receivedAt, with the call headers prepareCall sets and the removals Session's check names.
  // Its signature is not checked: the registry-session crate's webhook tests cover verification.
  const webhookChecks = new Set()
  async function startWebhookCheck({ receivedAt }) {
    const server = createServer(async (request, response) => {
      // The check reads the whole delivery before it answers.
      await new Promise(resolve => request.resume().once('end', resolve))
      if (request.method === 'DELETE' && request.url === '/pass/registry-call-pass') {
        const pass = /^Bearer (\S+)$/u.exec(request.headers.authorization ?? '')?.[1]
        if (pass !== undefined && store.find(pass) !== undefined) store.end(pass)
        response.writeHead(204).end()
        return
      }
      const name = /^\/webhook\/api\/webhooks\/functions\/([a-z][a-z0-9-]*)$/u.exec(request.url)?.[1]
      const event = request.headers['webhook-id']
      if (request.method !== 'POST' || name === undefined || typeof event !== 'string') {
        response.writeHead(404, { 'registry-session-answer': '1' }).end()
        return
      }
      const sent = prepareCall(name, {}, webhookCaller, { event, receivedAt })
      response.writeHead(200, {
        ...Object.fromEntries(sent), 'x-envoy-auth-headers-to-remove': serviceCallRemoves.join(','),
      }).end()
    })
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
    webhookChecks.add(server)
    return 'http://127.0.0.1:' + server.address().port
  }

  return {
    productsUrl: new URL(door.origin).host, passes: store, refusals, prepareCall, call, rawCall, gatewaySession,
    startWebhookCheck,
    close: async () => {
      await settled()
      await door.close()
      for (const server of webhookChecks) await new Promise(resolve => server.close(resolve))
    },
  }
}

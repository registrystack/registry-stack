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
// records through the generated client, so a call reaches the stub BReg.
const listRecords = `import { defineFunction } from '../../generated/server.js'

export default defineFunction(async (_request, permits) => {
  const page = await permits.list('licence', { accessProfile: 'licence-officer' })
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

export default defineFunction(async request => Response.json(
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

export default defineFunction(async () => {
  const url = new URL(import.meta.url)
  return Response.json({ protocol: url.protocol, file: url.pathname.split('/').slice(-2).join('/') })
})
`

// A test-only page function whose error escapes its binding, so each host gives its own 500.
const failAlways = `import { defineFunction } from '../../generated/server.js'

export default defineFunction(async () => {
  throw new Error('synthetic failure')
})
`

// A test-only page function that answers with as many bytes as the page asks for, so a call
// can reach the rstack dev gateway's answer limit.
const sizedAnswer = `import { defineFunction } from '../../generated/server.js'

export default defineFunction(async request => {
  const { size } = await request.json()
  return new Response('x'.repeat(size), { headers: { 'content-type': 'text/plain' } })
})
`

// A test-only page function that answers with the status the page asks for and a Location.
const redirectAnswer = `import { defineFunction } from '../../generated/server.js'

export default defineFunction(async request => {
  const { status } = await request.json()
  return new Response(null, { status, headers: { location: '/elsewhere' } })
})
`

// A test-only page function that answers with as many bytes as the page asks for, encoded with
// the content codings the page names, so a call reaches the rstack dev gateway's decoding. A
// deflate answer comes without its zlib wrapper when the page asks, random bytes stay about as
// long once encoded, and a corrupt answer is not encoded at all.
const encodedAnswer = `import { defineFunction } from '../../generated/server.js'

export default defineFunction(async request => {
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

export default defineFunction(async request => Response.json(
  Object.fromEntries([...request.headers].filter(([name]) => names.includes(name))),
))
`

const bregctl = `#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == --version ]]; then printf 'bregctl %s\\n' "$REFERENCE_FIXTURE_VERSION"; exit; fi
[[ "$1" == generate && "$2" == openapi && -d "$3" && "$4" == --output ]]
mkdir -p "$5/generated"
cp "$REFERENCE_FIXTURE_OPENAPI" "$5/generated/openapi.json"
`

// permit-review's assess-permit for pages and digest-application for the
// Coordinator only, plus list-records, echo-request, module-file, fail-always, sized-answer,
// encoded-answer, redirect-answer and transport-headers for pages, as one exported bundle.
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
    ['transport-headers', transportHeadersFunction],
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
  const functions = ['assess-permit', 'digest-application', 'list-records', 'echo-request', 'module-file', 'fail-always', 'sized-answer', 'encoded-answer',
        'redirect-answer', 'transport-headers']
  await buildPreview({
    file: join(project, 'service.yaml'),
    workspaceRoot: root,
    declarationDigest: createHash('sha256').update(service).digest('hex'),
    product: { id: 'permits', member: 'permits', project: join(project, 'project'), audience: 'urn:example:permits', profile: 'permit-applicant' },
    ui: { project: join(project, 'web'), output: join(project, 'web', 'dist') },
    functions: Object.fromEntries(functions.map(name => [name, join(project, 'functions', name, 'index.ts')])),
    preview: {
      page: '/', breg: {}, functions: ['assess-permit', 'list-records', 'echo-request', 'module-file', 'fail-always', 'sized-answer', 'encoded-answer',
        'redirect-answer', 'transport-headers'],
      coordinatorFunctions: ['digest-application'],
    },
  }, built)

  const bundle = join(root, 'bundle')
  const manifest = JSON.parse(await readFile(join(built, 'manifest.json'), 'utf8'))
  await mkdir(join(bundle, 'functions'), { recursive: true })
  await copyFile(join(built, 'manifest.json'), join(bundle, 'manifest.json'))
  for (const name of manifest.functions) {
    await copyFile(join(built, 'functions', name + '.mjs'), join(bundle, 'functions', name + '.mjs'))
  }
  await mkdir(dirname(join(bundle, manifest.staticOutput)), { recursive: true })
  await cp(join(built, manifest.staticOutput), join(bundle, manifest.staticOutput), { recursive: true })
  return { root, bundle, manifest }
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

import { createHash } from 'node:crypto'
import { constants } from 'node:fs'
import { open, readdir, realpath } from 'node:fs/promises'
import { isAbsolute, join, relative, sep } from 'node:path'
import { pathToFileURL } from 'node:url'
import { serve } from 'srvx/node'

const functionName = 'register-business'
// The Session gateway relays the browser's /api/functions/<name> to this path on the host.
const relayedPath = '/functions/' + functionName
const bindingPath = '/api/functions/' + functionName
const bregOrigin = 'http://127.0.0.1:8100'
const preparationTimeoutMs = 2_000
// register-business takes exactly these two fields, within the Record type's limits.
const registrationLimits = { legalName: 160, registrationNumber: 32 }
const pages = new Map([
  ['/index.html', 'text/html; charset=utf-8'],
  ['/app.js', 'text/javascript; charset=utf-8'],
  ['/service.css', 'text/css; charset=utf-8'],
])

// Every bundle path below the root, files and links alike, sorted by bytes.
async function bundlePaths(root, directory = '') {
  const paths = []
  for (const entry of await readdir(join(root, directory), { withFileTypes: true })) {
    const path = join(directory, entry.name)
    paths.push(...entry.isDirectory() ? await bundlePaths(root, path) : [path])
  }
  return paths.sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)))
}

async function readBundle(directory) {
  if (!isAbsolute(directory ?? '')) throw new Error('Use an absolute preview bundle directory.')
  const root = await realpath(directory)
  const paths = await bundlePaths(root)
  const manifestPath = 'manifest.json'
  const manifestBytes = await withBundleFile(root, manifestPath, file => file.readFile())
  const manifest = JSON.parse(manifestBytes)
  if (manifest.product?.id !== 'businesses' || manifest.product.profile !== 'business-registrar'
    || !Array.isArray(manifest.functions) || manifest.functions.length !== 1 || manifest.functions[0] !== functionName
    || typeof manifest.staticOutput !== 'string' || !manifest.staticOutput || isAbsolute(manifest.staticOutput)) {
    throw new Error('Use the business-registration preview bundle.')
  }
  const modulePath = 'functions/' + functionName + '.mjs'
  const assetPaths = Array.from(pages.keys(), name => [name, join(manifest.staticOutput, name)])
  const retained = new Map()
  const required = new Set([modulePath, ...assetPaths.map(([, path]) => path)])
  // Use only the bytes hashed here for the manifest, module and served assets.
  const hashes = []
  for (const path of paths) {
    const hash = createHash('sha256')
    if (path === manifestPath) {
      hash.update(manifestBytes)
    } else if (required.delete(path)) {
      const bytes = await withBundleFile(root, path, file => file.readFile())
      retained.set(path, bytes)
      hash.update(bytes)
    } else {
      await withBundleFile(root, path, async file => {
        for await (const chunk of file.createReadStream({ autoClose: false })) hash.update(chunk)
      })
    }
    hashes.push([path, hash.digest('hex')])
  }
  if (required.size || !paths.includes(manifestPath)) {
    throw Object.assign(new Error('The preview bundle is missing a required file.'), { code: 'ENOENT' })
  }
  // The digest rstack dev export-preview prints: every bundle file, sorted by path.
  const digest = createHash('sha256').update(JSON.stringify(hashes)).digest('hex')
  return {
    digest,
    module: retained.get(modulePath),
    assets: new Map(assetPaths.map(([name, path]) => [name, retained.get(path)])),
  }
}

async function withBundleFile(root, path, read) {
  const resolved = await realpath(join(root, path))
  const location = relative(root, resolved)
  if (location === '..' || location.startsWith('..' + sep) || isAbsolute(location)) {
    throw new Error('A runtime file leaves the bundle.')
  }
  const file = await open(resolved, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    if (!(await file.stat()).isFile()) throw new Error('A preview bundle holds only regular files.')
    return await read(file)
  } finally {
    await file.close()
  }
}

export async function bundleDigest(directory) {
  return (await readBundle(directory)).digest
}

// Exactly the two register-business fields as nonblank strings within their limits, or
// undefined. A value naming anything else, such as an owner or an applicant, is refused: the
// Action declares only these two inputs. Each field is read once, so the value checked is the
// value returned.
function registration(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return undefined
  const names = Object.keys(value)
  if (names.length !== 2 || !names.every(name => Object.hasOwn(registrationLimits, name))) return undefined
  const checked = {}
  for (const [name, limit] of Object.entries(registrationLimits)) {
    const field = value[name]
    if (typeof field !== 'string' || !field.trim() || field.length > limit) return undefined
    checked[name] = field
  }
  return checked
}

// The host owns the binding: what the page may submit, what the function may return, and the
// one Action call, made with the caller's credential through the generated client.
function registrationBinding(createRegistryServerClient) {
  return {
    kind: 'create',
    path: bindingPath,
    preparationTimeoutMs,
    parseSubmission: value => {
      const preparation = registration(value)
      return preparation && { preparation }
    },
    parsePreparation: registration,
    async invoke(credential, { idempotencyKey, input, signal }) {
      const { businesses } = createRegistryServerClient({ baseUrl: bregOrigin, token: () => credential })
      const result = await businesses.invoke(functionName, input, {
        accessProfile: 'business-registrar',
        idempotencyKey,
        signal,
      })
      const business = result?.data?.results?.business
      return { recordId: business?.recordId, revision: business?.revision }
    },
  }
}

// One line per answer for the operator: the failure class, the attempt key and the status.
// The binding gives it no submitted or prepared value and no credential.
function logOutcome(outcome) {
  console.log(JSON.stringify({ event: 'holder-outcome', ...outcome }))
}

// The host's own answers report like the binding's: a hook that throws or rejects is logged and
// leaves the answer unchanged.
function hostReporter(report) {
  const failed = () => { console.error('The holder outcome hook failed.') }
  return (status, outcomeClass = 'request-refused') => {
    try {
      const returned = report({ class: outcomeClass, attemptKey: undefined, status })
      if (typeof returned?.then === 'function') Promise.resolve(returned).catch(failed)
    } catch {
      failed()
    }
  }
}

function requestFunction(request, handle, reportHost) {
  const url = new URL(request.url)
  if (url.pathname !== relayedPath || url.search) {
    reportHost(404)
    return new Response(null, { status: 404, headers: { 'cache-control': 'no-store' } })
  }
  // Before a Request is built: the Fetch constructor refuses methods such as TRACE.
  if (request.method !== 'POST') {
    reportHost(405)
    return new Response(null, { status: 405, headers: { allow: 'POST', 'cache-control': 'no-store' } })
  }
  // This listener is private loopback inside the function host's namespace. Only Session's
  // Envoy reaches it, through the owner-only relay socket, and the gateway supplies the caller's
  // bearer. The binding checks the browser-facing path, so hand it that path.
  return handle(new Request(new URL(bindingPath, url), {
    method: request.method,
    headers: request.headers,
    body: request.body,
    duplex: 'half',
    signal: request.signal,
  }))
}

function requestPage(request, assets) {
  const pathname = new URL(request.url).pathname
  const path = pathname === '/' ? '/index.html' : pathname
  const bytes = assets.get(path)
  if (!bytes) return new Response(null, { status: 404 })
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return new Response(null, { status: 405, headers: { allow: 'GET, HEAD' } })
  }
  return new Response(request.method === 'GET' ? bytes : null, {
    headers: {
      'content-type': pages.get(path),
      'x-content-type-options': 'nosniff',
      // The same policy the rstack dev preview gateway sends with the page.
      'content-security-policy': "default-src 'self'; base-uri 'none'; frame-ancestors 'none'",
    },
  })
}

export async function startHost(directory, expectedDigest, {
  functionsPort = 8300, pagesPort = 8200, client, report = logOutcome,
} = {}) {
  const bundle = await readBundle(directory)
  if (bundle.digest !== expectedDigest) throw new Error('The preview bundle digest differs from the deployment pin.')
  // Import the bytes that were checked, and use only the function's prepare export. The host
  // keeps the caller's credential and the product client; the function never receives either.
  const { prepare } = await import('data:text/javascript;base64,' + bundle.module.toString('base64'))
  if (typeof prepare !== 'function') throw new TypeError('The compiled registration module must export prepare.')
  // The client generated from the sealed project at the recipe step, never from the bundle.
  const { createRegistryServerClient, createHolderActionHandler } = client ?? await import('./host-client.mjs')
  const handle = createHolderActionHandler(registrationBinding(createRegistryServerClient), prepare, { onOutcome: report })
  const reportHost = hostReporter(report)

  const options = { hostname: '127.0.0.1', silent: true, gracefulShutdown: false }
  const functions = serve({
    ...options,
    port: functionsPort,
    // An outer bound only: the binding answers 413 itself past 32 KiB.
    maxRequestBodySize: 65_536,
    fetch: request => requestFunction(request, handle, reportHost),
    error(error) {
      if (error?.code === 'ERR_BODY_TOO_LARGE') {
        reportHost(413)
        return new Response(null, { status: 413 })
      }
      console.error('The registration function could not complete its request.')
      reportHost(500, 'unresolved')
      return new Response(null, { status: 500 })
    },
  })
  const staticPages = serve({ ...options, port: pagesPort, fetch: request => requestPage(request, bundle.assets) })
  try {
    await Promise.all([functions.ready(), staticPages.ready()])
  } catch (error) {
    await Promise.allSettled([functions.close(true), staticPages.close(true)])
    throw error
  }
  return {
    functionsOrigin: new URL(functions.url).origin,
    pagesOrigin: new URL(staticPages.url).origin,
    close: () => Promise.all([functions.close(true), staticPages.close(true)]),
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (process.argv[2] === '--digest') {
    console.log(await bundleDigest(process.argv[3]))
  } else {
    try {
      const host = await startHost(process.env.BUSINESS_BUNDLE, process.env.BUSINESS_BUNDLE_SHA256)
      const stop = () => host.close().catch(() => {
        console.error('The reference host could not close its listeners.')
        process.exitCode = 1
      })
      process.once('SIGINT', stop)
      process.once('SIGTERM', stop)
    } catch (error) {
      const message = error.message === 'The preview bundle digest differs from the deployment pin.'
        ? error.message
        : 'The reference host could not load its checked bundle or start its private listeners.'
      // The error code (for example ENOENT or EADDRINUSE) names the cause without file contents.
      console.error(error?.code ? `${message} (${error.code})` : message)
      process.exitCode = 1
    }
  }
}

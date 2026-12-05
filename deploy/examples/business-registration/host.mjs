import { createHash, randomUUID, timingSafeEqual } from 'node:crypto'
import { constants, realpathSync } from 'node:fs'
import { open, readdir, realpath } from 'node:fs/promises'
import { isBuiltin, registerHooks } from 'node:module'
import { dirname, extname, isAbsolute, join, relative, resolve as resolvePath, sep } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { brotliDecompress, constants as zlibConstants, gunzip, inflate, inflateRaw, zstdDecompress } from 'node:zlib'
import { serve } from 'srvx/node'

// The Session gateway relays the browser's /api/functions/<name> to /functions/<name> on the
// page listener. The Coordinator calls the same path on its own listener.
const functionPath = /^\/functions\/([a-z][a-z0-9_-]{0,63})$/u
const localId = /^[a-z][a-z0-9_-]{0,63}$/u
const maximumFunctions = 64
// The manifest size rstack dev export-preview accepts.
const maximumManifestBytes = 1024 * 1024
// The rstack dev function host's request body limit.
const maxRequestBodySize = 32_768
// The rstack dev gateway's limit on a function's answer to a page, once decoded, and how long it
// waits for one.
const maxPageAnswerSize = 4 * 1024 * 1024
const pageAnswerTimeoutMs = 15_000
const bearer = /^Bearer [A-Za-z0-9._-]+$/u
const hostKeyLine = /^([A-Za-z0-9_-]{32,256})\n?$/u
// The host's own answers carry the rstack dev function host's bodies, never error text.
const answers = new Map([
  [401, 'Caller required'], [404, 'Not Found'], [405, 'Method Not Allowed'],
  [413, 'Payload Too Large'], [500, 'Function unavailable'],
])
// The rstack dev gateway's function route: the request headers it copies to a function beside
// the bearer, the answer headers it keeps, and the trace context it lets through.
const relayedRequestHeaders = ['accept', 'content-type', 'if-match', 'idempotency-key']
const relayedAnswerHeaders = ['content-type', 'etag', 'retry-after']
// The statuses fetch treats as redirects. The rstack dev gateway's fetch may not follow one, so
// it answers 502 instead.
const redirectStatuses = new Set([301, 302, 303, 307, 308])
// The statuses whose answer has no body.
const emptyStatuses = new Set([204, 205, 304])
// The content codings the rstack dev gateway's HTTP client, Node's fetch, decodes, as leniently
// and to the same limits: an answer may name five at most, and one naming any other coding
// passes as it is.
const maxContentCodings = 5
const decodeLimit = { maxOutputLength: maxPageAnswerSize }
const zlibLenient = { ...decodeLimit, finishFlush: zlibConstants.Z_SYNC_FLUSH }
const decodeGzip = bytes => promisify(gunzip)(bytes, zlibLenient)
const answerDecoders = new Map([
  ['gzip', decodeGzip],
  ['x-gzip', decodeGzip],
  // A deflate answer may come with or without its zlib wrapper.
  ['deflate', bytes => bytes.length === 0 ? bytes : promisify((bytes[0] & 0x0f) === 8 ? inflate : inflateRaw)(bytes, zlibLenient)],
  ['br', bytes => promisify(brotliDecompress)(bytes, { ...decodeLimit, finishFlush: zlibConstants.BROTLI_OPERATION_FLUSH })],
  ['zstd', bytes => promisify(zstdDecompress)(bytes, { ...decodeLimit, finishFlush: zlibConstants.ZSTD_e_end })],
])
const traceContext = /^00-(?!0{32}-)[0-9a-f]{32}-(?!0{16}-)[0-9a-f]{16}-[0-9a-f]{2}$/u
const pageAnswerSecurity = { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' }
// The static files the rstack dev preview gateway serves: every file of these types below the
// static output whose path segments are all plain names.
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
const segment = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u
const htmlPage = /^\/(?:[A-Za-z0-9][A-Za-z0-9_-]*\/)*[A-Za-z0-9][A-Za-z0-9_-]*\.html$/u

// A refusal whose message names no file content, request value or credential, so the command
// line prints it as it is.
class HostError extends Error {}

// Every file path below the root, sorted by bytes. rstack dev export-preview writes only
// directories and regular files, so a link or any other entry refuses the bundle.
async function bundlePaths(root, directory = '') {
  const paths = []
  for (const entry of await readdir(join(root, directory), { withFileTypes: true })) {
    const path = join(directory, entry.name)
    if (!entry.isDirectory() && !entry.isFile()) throw new HostError('A preview bundle holds only regular files.')
    paths.push(...entry.isDirectory() ? await bundlePaths(root, path) : [path])
  }
  return paths.sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)))
}

function distinctIds(value) {
  return Array.isArray(value) && value.every(name => typeof name === 'string' && localId.test(name))
    && new Set(value).size === value.length
}

// The functions the manifest names, split as rstack dev splits them: page functions, and
// Coordinator-only functions a page never reaches. Together they are exactly the compiled
// functions the bundle holds.
function functionSelection(manifest) {
  const preview = manifest.preview
  const page = preview?.functions
  const coordinatorOnly = preview?.coordinatorFunctions === undefined ? [] : preview.coordinatorFunctions
  const all = manifest.functions
  if (!distinctIds(page) || !distinctIds(coordinatorOnly) || !distinctIds(all)
    || coordinatorOnly.some(name => page.includes(name)) || all.length > maximumFunctions
    || all.length !== page.length + coordinatorOnly.length
    || !all.every(name => page.includes(name) || coordinatorOnly.includes(name))) {
    return undefined
  }
  return { all, page: new Set(page), coordinatorOnly: new Set(coordinatorOnly) }
}

// The page a browser gets at /, as rstack dev selects it.
function previewPage(preview) {
  const page = preview?.page === '/' ? '/index.html' : preview?.page
  return typeof page === 'string' && htmlPage.test(page) ? page : undefined
}

// The static files the bundle serves, by route, from the bundle's paths below its static output.
function staticRoutes(paths, staticOutput) {
  const prefix = staticOutput + '/'
  return paths.filter(path => path.startsWith(prefix)).flatMap(path => {
    const route = '/' + path.slice(prefix.length)
    const served = route.slice(1).split('/').every(part => segment.test(part)) && contentTypes.has(extname(route))
    return served ? [[route, path]] : []
  })
}

// The manifest as one JSON object, or a refusal.
function parsedManifest(bytes) {
  let manifest
  try {
    manifest = JSON.parse(bytes)
  } catch {
    throw new HostError('Use a preview bundle from rstack dev export-preview.')
  }
  if (manifest === null || typeof manifest !== 'object' || Array.isArray(manifest)) {
    throw new HostError('Use a preview bundle from rstack dev export-preview.')
  }
  return manifest
}

async function readBundle(directory) {
  if (!isAbsolute(directory ?? '')) throw new HostError('Use an absolute preview bundle directory.')
  const root = await realpath(directory)
  const paths = await bundlePaths(root)
  const manifestPath = 'manifest.json'
  const manifestBytes = await withBundleFile(root, manifestPath, async file => {
    // At most one byte past the limit, so a manifest that grows while it is read is refused too.
    const buffer = Buffer.alloc(maximumManifestBytes + 1)
    let length = 0
    while (length < buffer.length) {
      const { bytesRead } = await file.read(buffer, length, buffer.length - length, length)
      if (bytesRead === 0) break
      length += bytesRead
    }
    if (length > maximumManifestBytes) throw new HostError('The preview manifest exceeds 1 MiB.')
    return buffer.subarray(0, length)
  })
  const manifest = parsedManifest(manifestBytes)
  const selection = functionSelection(manifest)
  const page = previewPage(manifest.preview)
  // A relative static output with no empty, current or parent segment.
  if (typeof manifest.product?.id !== 'string' || !localId.test(manifest.product.id) || !selection || !page
    || typeof manifest.staticOutput !== 'string'
    || !manifest.staticOutput.split('/').every(part => part && part !== '.' && part !== '..')) {
    throw new HostError('Use a preview bundle from rstack dev export-preview.')
  }
  const modulePaths = selection.all.map(name => [name, 'functions/' + name + '.mjs'])
  const assetPaths = staticRoutes(paths, manifest.staticOutput)
  const retained = new Map()
  const required = new Set([...modulePaths, ...assetPaths].map(([, path]) => path))
  // The page is one of the files the host serves, as the rstack dev gateway requires. One the
  // bundle holds outside them would answer 404 at /.
  if (!assetPaths.some(([route]) => route === page)) {
    const pagePath = join(manifest.staticOutput, page)
    if (paths.includes(pagePath)) throw new HostError('The preview page is a file the host does not serve.')
    required.add(pagePath)
  }
  // Use only the bytes hashed here for the manifest, modules and served assets.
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
    root,
    productId: manifest.product.id,
    page: selection.page,
    coordinatorOnly: selection.coordinatorOnly,
    pagePath: page,
    modules: new Map(modulePaths.map(([name, path]) => [name, retained.get(path)])),
    assets: new Map(assetPaths.map(([route, path]) => [route, retained.get(path)])),
  }
}

async function withBundleFile(root, path, read) {
  const joined = join(root, path)
  const resolved = await realpath(joined)
  const location = relative(root, resolved)
  if (location === '..' || location.startsWith('..' + sep) || isAbsolute(location)) {
    throw new HostError('A runtime file leaves the bundle.')
  }
  // A link anywhere on the path resolves elsewhere, so the path must resolve to itself. The open
  // below takes the path as named, and O_NOFOLLOW refuses a link only as its last component: a
  // parent directory swapped for a link between the two checks is not refused here. Either way,
  // the bytes read here are the bytes the digest covers.
  if (resolved !== joined) throw new HostError('A preview bundle holds only regular files.')
  const file = await open(joined, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    if (!(await file.stat()).isFile()) throw new HostError('A preview bundle holds only regular files.')
    return await read(file)
  } finally {
    await file.close()
  }
}

export async function bundleDigest(directory) {
  return (await readBundle(directory)).digest
}

// The key the Coordinator presents as its bearer. It stays in this closure: never in the
// environment, a log line or an answer.
async function readHostKey(path) {
  if (!isAbsolute(path)) throw new HostError('Use an absolute function host key file path.')
  const file = await open(path, constants.O_RDONLY | constants.O_NONBLOCK)
  try {
    const info = await file.stat()
    if (!info.isFile()) throw new HostError('Use a regular function host key file.')
    const key = info.size <= 257 ? hostKeyLine.exec(await file.readFile('utf8'))?.[1] : undefined
    if (!key) throw new HostError('Expected one function host key of 32 to 256 URL-safe characters.')
    return key
  } finally {
    await file.close()
  }
}

// Compares fixed-size SHA-256 digests in constant time, so the timing shows neither the key
// nor its length.
function coordinatorAuthorizer(key) {
  const digest = value => createHash('sha256').update(value).digest()
  const expected = digest('Bearer ' + key)
  return header => timingSafeEqual(digest(header ?? ''), expected)
}

// Each function loads under its own file URL in the bundle, as rstack dev loads it, from the
// bytes hashed at start. The URL carries a query unique to its host and function, so no module
// the process imported earlier from the same file, by this host or any other, stands in for
// those bytes.
// A function's build bundles everything but Node's builtins into it, so a function imports
// only builtins. This guarantees the source bytes the host imports, and no more: it is not a
// sandbox, since a function holds Node's builtins and can read and run other code by its own
// means.
//
// One set of hooks serves every host in the process, so hosts that start at once see each
// other's entries. Each host adds its entries and its bundle root while it runs.
const hostModule = import.meta.url
const checkedEntries = new Map()
const bundleRoots = new Map()
let moduleHooks

const insideBundle = path => path !== undefined &&
  Array.from(bundleRoots.keys()).some(root => path === root || path.startsWith(root + sep))

// The file a path names, after links and the letter case a case-insensitive file system
// ignores. A path that names no file names no bundle file either.
function canonical(path) {
  try {
    return realpathSync.native(path)
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'ENOTDIR') return undefined
    throw error
  }
}

// A file URL whose file lies in a bundle, compared after percent-decoding, as named and as
// the file it resolves to. The URL is parsed as Node parses it, so a scheme in any letter case,
// or with control characters or spaces the parser drops, names the same file.
function resolvesIntoBundle(url) {
  const parsed = typeof url === 'string' && URL.canParse(url) ? new URL(url) : undefined
  const path = parsed?.protocol === 'file:' ? localPath(parsed) : undefined
  if (path === undefined) return false
  return insideBundle(path) || insideBundle(canonical(path))
}

// A path names a bundle file when it, or a directory above it, is in a bundle as spelled or
// as the file system finds it, before any link in its last part is followed.
function namesBundleFile(path) {
  for (let current = path; ; current = dirname(current)) {
    if (insideBundle(current) || insideBundle(canonical(current))) return true
    if (dirname(current) === current) return false
  }
}

// The local path a file URL names. A file URL with a host or an encoded slash names no local
// path, so it names no bundle file: Node refuses to load it too.
function localPath(url) {
  try {
    return fileURLToPath(url)
  } catch (error) {
    if (error.code === 'ERR_INVALID_FILE_URL_HOST' || error.code === 'ERR_INVALID_FILE_URL_PATH') return undefined
    throw error
  }
}

// The files a request names before Node resolves it: as a URL, as an import reads it, and as
// a path, as a CommonJS loader reads it. An absolute URL is parsed as an import parses it, so
// a scheme in any letter case, or with control characters or spaces the parser drops, names
// the same file. A bare package name parses as no URL.
function namedFiles(specifier, parent) {
  const named = []
  const relativePath = /^(?:\/|\.\.?\/)/u.test(specifier)
  const url = URL.canParse(specifier) ? new URL(specifier)
    : relativePath && URL.canParse(specifier, parent) ? new URL(specifier, parent) : undefined
  const path = url?.protocol === 'file:' ? localPath(url) : undefined
  if (path !== undefined) named.push(path)
  if (relativePath && parent?.startsWith('file:')) {
    named.push(resolvePath(dirname(fileURLToPath(parent)), specifier))
  }
  return named
}

const refuse = () => { throw new HostError('A function imports a bundle file the host did not check.') }

function moduleHooksFor() {
  return registerHooks({
    resolve(specifier, context, nextResolve) {
      const parent = context.parentURL
      // A function's own import, or a loader made from its URL, which some Node 24 releases
      // name without the query.
      const fromBundle = parent !== undefined &&
        (checkedEntries.has(parent) || (parent.startsWith('file:') && namesBundleFile(fileURLToPath(parent))))
      if (fromBundle && !isBuiltin(specifier)) {
        throw new HostError('A function imports a module other than a Node builtin.')
      }
      if (checkedEntries.has(specifier)) {
        if (parent !== hostModule) refuse()
        return { url: specifier, format: 'module', shortCircuit: true }
      }
      if (namedFiles(specifier, parent).some(namesBundleFile)) refuse()
      const resolved = nextResolve(specifier, context)
      if (resolvesIntoBundle(resolved.url)) refuse()
      return resolved
    },
    load(url, context, nextLoad) {
      const source = checkedEntries.get(url)
      if (source) return { format: 'module', source, shortCircuit: true }
      if (resolvesIntoBundle(url)) refuse()
      return nextLoad(url, context)
    },
  })
}

// Each entry's query is a random identity of its own, so no function derives another's entry
// URL from its own.
function checkedModules(root, modules) {
  const urls = new Map(Array.from(modules.keys(), name => [
    name, pathToFileURL(join(root, 'functions', name + '.mjs')).href + '?reference-host=' + randomUUID(),
  ]))
  for (const [name, url] of urls) checkedEntries.set(url, modules.get(name))
  bundleRoots.set(root, (bundleRoots.get(root) ?? 0) + 1)
  moduleHooks ??= moduleHooksFor()
  let registered = true
  const deregister = () => {
    if (!registered) return
    registered = false
    for (const url of urls.values()) checkedEntries.delete(url)
    const hosts = bundleRoots.get(root) - 1
    if (hosts > 0) bundleRoots.set(root, hosts)
    else bundleRoots.delete(root)
    if (bundleRoots.size === 0) {
      moduleHooks.deregister()
      moduleHooks = undefined
    }
  }
  return { urls, deregister }
}

// Each function's default export is its generated defineFunction binding. It gets the same
// prepared run rstack dev gives it: the product's connection, and no credential.
async function functionHandlers(bundle, urls, bregOrigin) {
  const run = Object.freeze({
    products: Object.freeze({ [bundle.productId]: Object.freeze({ baseUrl: bregOrigin }) }),
  })
  const handlers = new Map()
  for (const name of bundle.modules.keys()) {
    let handler
    try {
      const { default: createHandler } = await import(urls.get(name))
      handler = await createHandler(run)
    } catch (cause) {
      if (cause instanceof HostError) throw cause
      throw new HostError('Cannot initialize function ' + name + '. Export the generated defineFunction binding.', { cause })
    }
    if (typeof handler !== 'function') {
      throw new HostError('Cannot initialize function ' + name + '. Export the generated defineFunction binding.')
    }
    handlers.set(name, handler)
  }
  return handlers
}

// One line per call: the function the bundle names (or null), the caller kind and the status.
// It carries no request value, header or credential.
function logOutcome(outcome) {
  console.log(JSON.stringify(outcome))
}

// A hook that throws or rejects is logged and leaves the answer unchanged.
function outcomeReporter(report) {
  const failed = () => { console.error('The function outcome hook failed.') }
  return (name, caller, status) => {
    try {
      const returned = report({ function: name, caller, status })
      if (typeof returned?.then === 'function') Promise.resolve(returned).catch(failed)
    } catch {
      failed()
    }
  }
}

// The host's own answer, with the headers the rstack dev part that gives it sends: none on the
// Coordinator listener, as from the function host, and the gateway's own on the page listener.
function hostAnswer(status, headers = {}) {
  return new Response(answers.get(status), { status, headers })
}

// The function a path names, when it is a declared one, without a query.
function requestedFunction(request, handlers) {
  const url = new URL(request.url)
  const name = url.search ? undefined : functionPath.exec(url.pathname)?.[1]
  return handlers.has(name) ? name : null
}

// The whole body, read before any function runs, or null past the limit. srvx refuses a
// longer body with ERR_BODY_TOO_LARGE, and this read stops at the same size.
async function readBody(request) {
  const chunks = []
  let length = 0
  try {
    for await (const chunk of request.body ?? []) {
      length += chunk.length
      if (length > maxRequestBodySize) return null
      chunks.push(chunk)
    }
  } catch (error) {
    if (error?.code === 'ERR_BODY_TOO_LARGE') return null
    throw error
  }
  return Buffer.concat(chunks, length)
}

// A Coordinator function receives a fresh request with the body read above and the headers
// the Coordinator sent, less any credential: nothing on it leads back to the host key.
const credentialHeaders = ['authorization', 'cookie', 'proxy-authorization']
function coordinatorRequest(request, body) {
  const headers = new Headers(request.headers)
  for (const name of credentialHeaders) headers.delete(name)
  return new Request(request.url, { method: 'POST', headers, body })
}

// A page function sees what the rstack dev gateway relays to it: the person's bearer, which the
// defineFunction binding hands to its product client, and four application headers.
function pageRequest(request, body) {
  // The gateway's fetch sends Accept: */* when the page sends none.
  const headers = new Headers({ authorization: request.headers.get('authorization'), accept: '*/*' })
  for (const name of relayedRequestHeaders) {
    const value = request.headers.get(name)
    if (value !== null) headers.set(name, value)
  }
  return new Request(request.url, { method: 'POST', headers, body })
}

// Stops a function's answer stream without waiting for it, since its cancel callback may never
// settle. A stream that fails to stop is reported apart from the answer, with no error text.
function stopAnswer(stream) {
  stream.cancel().catch(() => { console.error('The reference host could not stop a function answer.') })
}

// A stream that hands out chunks at once, such as empty or one-byte chunks, resolves each read
// as a microtask and would hold the event loop until it ends. The reader yields to the event
// loop every answerYieldReads reads, so timers, the deadline among them, and the other
// listeners run meanwhile. Function code is reviewed and can hold the loop by other means:
// this keeps a slow answer from stalling the host, and is no boundary.
const answerYieldReads = 64

// A function's whole answer stream, read as the rstack dev gateway reads it: at most 4 MiB,
// before its deadline. Any other end stops the stream and refuses the answer.
async function answerBytes(stream, timeout) {
  if (stream === null) return Buffer.alloc(0)
  const reader = stream.getReader()
  const chunks = []
  let length = 0
  let reads = 0
  let failed = false
  let timer
  const expired = new Promise((_resolve, reject) => {
    timer = setTimeout(() => reject(new RangeError('The function answer passed its deadline.')), timeout)
  })
  try {
    for (;;) {
      reads += 1
      if (reads % answerYieldReads === 0) await new Promise(resolve => setImmediate(resolve))
      const read = reader.read().catch(error => {
        failed = true
        throw error
      })
      const { done, value } = await Promise.race([read, expired])
      if (done) return Buffer.concat(chunks, length)
      if (!(value instanceof Uint8Array)) throw new TypeError('A function answer streams bytes.')
      if (value.byteLength === 0) continue
      length += value.byteLength
      if (length > maxPageAnswerSize) throw new RangeError('The function answer exceeds 4 MiB.')
      chunks.push(value)
    }
  } catch (error) {
    // A stream that failed has stopped already.
    if (!failed) stopAnswer(reader)
    throw error
  } finally {
    clearTimeout(timer)
  }
}

// The answer bytes decoded from the content codings the answer names, outermost last.
async function decodedAnswer(bytes, contentEncoding) {
  const codings = contentEncoding ? contentEncoding.toLowerCase().split(',').map(coding => coding.trim()) : []
  if (codings.length > maxContentCodings) throw new RangeError('The function answer names too many content codings.')
  if (!codings.every(coding => answerDecoders.has(coding))) return bytes
  let decoded = bytes
  for (const coding of codings.toReversed()) decoded = await answerDecoders.get(coding)(decoded)
  return decoded
}

// The browser gets what the rstack dev gateway returns from a function: its status and body,
// decoded, the headers it keeps, and its own. A function cannot set a cookie or any other
// header. A redirect, an answer past the gateway's limit once decoded or its deadline, or one
// that fails while it is read or decoded answers 502 as there.
async function pageAnswer(response, timeout) {
  const unavailable = () =>
    Response.json({ message: 'Preview service unavailable' }, { status: 502, headers: pageAnswerSecurity })
  if (redirectStatuses.has(response.status)) {
    if (response.body !== null) stopAnswer(response.body)
    return unavailable()
  }
  let body = null
  if (!emptyStatuses.has(response.status)) {
    try {
      body = await decodedAnswer(await answerBytes(response.body, timeout), response.headers.get('content-encoding'))
    } catch {
      return unavailable()
    }
  }
  const headers = new Headers(pageAnswerSecurity)
  for (const name of relayedAnswerHeaders) {
    const value = response.headers.get(name)
    if (value !== null) headers.set(name, value)
  }
  const trace = response.headers.get('traceparent')
  if (trace !== null && traceContext.test(trace)) headers.set('traceparent', trace)
  return new Response(body, { status: response.status, headers })
}

// The function's answer, shaped for its caller inside the same error boundary. A function that
// throws, or answers with anything but a Response of status 200 to 599, gets the host's 500:
// Response.error() has status 0, which no HTTP answer carries.
async function invoke(handler, request, caller, answer) {
  try {
    const response = await handler(request, caller)
    if (!(response instanceof Response) || response.status < 200 || response.status > 599) {
      throw new TypeError('A function answers with a Response of status 200 to 599.')
    }
    return await answer(response)
  } catch {
    // The status alone reports the failure: an error's text may hold a request value.
    return answer(hostAnswer(500))
  }
}

// This listener is private loopback inside the function host's namespace. Only Session's Envoy
// reaches it, through the owner-only relay socket, and the gateway supplies the person's bearer,
// which the defineFunction binding hands to the function's product client.
async function pageCall(request, handlers, pageFunctions, outcome, answerTimeout) {
  const name = requestedFunction(request, handlers)
  const refuse = (status, headers) => {
    outcome(name, 'page', status)
    return hostAnswer(status, { ...pageAnswerSecurity, ...headers })
  }
  if (!pageFunctions.has(name)) return refuse(404)
  // Before a Request is built: the Fetch constructor refuses methods such as TRACE.
  if (request.method !== 'POST') return refuse(405, { allow: 'POST' })
  if (!bearer.test(request.headers.get('authorization') ?? '')) return refuse(401)
  const body = await readBody(request)
  if (body === null) {
    // The rstack dev gateway's own refusal: it bounds a page's upload before it relays it.
    outcome(name, 'page', 413)
    return Response.json({ message: 'Payload too large' }, { status: 413, headers: pageAnswerSecurity })
  }
  const answered = await invoke(handlers.get(name), pageRequest(request, body), 'page',
    response => pageAnswer(response, answerTimeout))
  outcome(name, 'page', answered.status)
  return answered
}

// This listener is private loopback too, and admits only the Coordinator's host key. The
// function runs as a Coordinator call: its product client carries no registry authority.
async function coordinatorCall(request, handlers, admits, outcome) {
  const name = requestedFunction(request, handlers)
  const refuse = status => {
    outcome(name, 'coordinator', status)
    return hostAnswer(status)
  }
  if (request.method !== 'POST' || !name) return refuse(404)
  if (!admits(request.headers.get('authorization'))) return refuse(401)
  const body = await readBody(request)
  if (body === null) return refuse(413)
  const answered = await invoke(handlers.get(name), coordinatorRequest(request, body), 'coordinator', response => response)
  outcome(name, 'coordinator', answered.status)
  return answered
}

function requestPage(request, assets, page) {
  const pathname = new URL(request.url).pathname
  const path = pathname === '/' ? page : pathname
  const bytes = assets.get(path)
  if (!bytes) return new Response(null, { status: 404 })
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return new Response(null, { status: 405, headers: { allow: 'GET, HEAD' } })
  }
  return new Response(request.method === 'GET' ? bytes : null, {
    headers: {
      'content-type': contentTypes.get(extname(path)),
      'x-content-type-options': 'nosniff',
      // The same policy the rstack dev preview gateway sends with the page.
      'content-security-policy': "default-src 'self'; base-uri 'none'; frame-ancestors 'none'",
    },
  })
}

export async function startHost(directory, expectedDigest, {
  functionsPort = 8300, pagesPort = 8200, coordinatorPort = 8301, hostKeyFile,
  bregOrigin = 'http://127.0.0.1:8100', report = logOutcome, pageAnswerTimeout = pageAnswerTimeoutMs,
} = {}) {
  const bundle = await readBundle(directory)
  if (bundle.digest !== expectedDigest) throw new HostError('The preview bundle digest differs from the deployment pin.')
  const hostKey = hostKeyFile === undefined ? undefined : await readHostKey(hostKeyFile)
  if (hostKey === undefined && bundle.coordinatorOnly.size) {
    throw new HostError('The bundle has Coordinator-only functions. Give the host its function host key file.')
  }
  const modules = checkedModules(bundle.root, bundle.modules)
  let handlers
  try {
    handlers = await functionHandlers(bundle, modules.urls, bregOrigin)
  } catch (error) {
    modules.deregister()
    throw error
  }
  const outcome = outcomeReporter(report)

  const options = { hostname: '127.0.0.1', silent: true, gracefulShutdown: false, maxRequestBodySize }
  // Each call reports its own failure. This answers only a fault in the host itself.
  const failed = headers => () => {
    console.error('The reference host could not answer a request.')
    return hostAnswer(500, headers)
  }
  const error = failed()
  const listeners = [
    serve({
      ...options, port: functionsPort, error: failed(pageAnswerSecurity),
      fetch: request => pageCall(request, handlers, bundle.page, outcome, pageAnswerTimeout),
    }),
    serve({ ...options, port: pagesPort, fetch: request => requestPage(request, bundle.assets, bundle.pagePath) }),
  ]
  if (hostKey !== undefined) {
    const admits = coordinatorAuthorizer(hostKey)
    listeners.push(serve({
      ...options, port: coordinatorPort, error, fetch: request => coordinatorCall(request, handlers, admits, outcome),
    }))
  }
  const close = async () => {
    try {
      await Promise.all(listeners.map(listener => listener.close(true)))
    } finally {
      modules.deregister()
    }
  }
  try {
    await Promise.all(listeners.map(listener => listener.ready()))
  } catch (error) {
    await Promise.allSettled(listeners.map(listener => listener.close(true)))
    modules.deregister()
    throw error
  }
  const [functions, staticPages, coordinator] = listeners
  return {
    functionsOrigin: new URL(functions.url).origin,
    pagesOrigin: new URL(staticPages.url).origin,
    coordinatorOrigin: coordinator && new URL(coordinator.url).origin,
    close,
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (process.argv[2] === '--digest') {
    console.log(await bundleDigest(process.argv[3]))
  } else {
    try {
      // FUNCTION_HOST_KEY_FILE names the key file. The key itself never enters the environment.
      const host = await startHost(process.env.BUSINESS_BUNDLE, process.env.BUSINESS_BUNDLE_SHA256, {
        hostKeyFile: process.env.FUNCTION_HOST_KEY_FILE || undefined,
      })
      const stop = () => host.close().catch(() => {
        console.error('The reference host could not close its listeners.')
        process.exitCode = 1
      })
      process.once('SIGINT', stop)
      process.once('SIGTERM', stop)
    } catch (error) {
      const message = error instanceof HostError
        ? error.message
        : 'The reference host could not load its checked bundle or start its private listeners.'
      // The error code (for example ENOENT or EADDRINUSE) names the cause without file contents.
      console.error(error?.code ? `${message} (${error.code})` : message)
      process.exitCode = 1
    }
  }
}

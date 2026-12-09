import staticTypes from './static-types.json' with { type: 'json' }
import { configureEgressProxy, isValidRelayHost } from './egress-fetch.mjs'
import { createHash, randomUUID } from 'node:crypto'
import { constants, realpathSync } from 'node:fs'
import { lstat, open, readFile, readdir, realpath, unlink } from 'node:fs/promises'
import { isBuiltin, registerHooks } from 'node:module'
import { connect } from 'node:net'
import { dirname, extname, isAbsolute, join, relative, resolve as resolvePath, sep } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { brotliDecompress, constants as zlibConstants, gunzip, inflate, inflateRaw, zstdDecompress } from 'node:zlib'
import { serve } from 'srvx/node'

// Session's gateway sends admitted calls to the function listener with the public path,
// /api/functions/<id> and anything below it.
const functionPath = /^\/api\/functions\/([a-z][a-z0-9_-]{0,63})(?:\/|$)/u
const localId = /^[a-z][a-z0-9_-]{0,63}$/u
const secretName = /^[a-z][a-z0-9-]{0,62}$/u
const digestHex = /^[0-9a-f]{64}$/u
const callIdHex = /^[0-9a-f]{32}$/u
const maximumFunctions = 64
// The manifest size rstack dev export-preview accepts.
const maximumManifestBytes = 1024 * 1024
// The largest request limit a manifest can declare. The binding enforces it on the live body.
const maxFunctionBodySize = 8 * 1024 * 1024
// The limit on a function's answer, once decoded, that the dev gateway and this host collect.
const maxAnswerSize = 4 * 1024 * 1024
const defaultSecretsDir = '/run/secrets/functions'
const defaultConnectionsDir = '/run/connections/functions'
const connectionSecretPrefix = 'connection-'
const connectionName = /^[a-z][a-z0-9-]{0,29}$/u
const maximumConnectionBytes = 16 * 1024
// The host's own answers outside a function call carry a short body, never error text.
const answers = new Map([[401, 'Caller required'], [404, 'Not Found'], [405, 'Method Not Allowed']])
// The methods a Fetch Request cannot carry.
const forbiddenMethods = new Set(['CONNECT', 'TRACE', 'TRACK'])
// The statuses whose answer has no body.
const emptyStatuses = new Set([204, 205, 304])
// The headers that frame the bytes a function answered with. The host sends the decoded bytes,
// so it drops them and lets its server frame the answer.
const answerFraming = ['connection', 'content-encoding', 'content-length', 'keep-alive', 'transfer-encoding']
const problemType = 'https://id.registrystack.org/problems/registry-platform/function/'
const functionOutcomeHeader = 'registry-function-outcome'
// The content codings Node's fetch decodes, as leniently and to the same limits: an answer may
// name five at most, and one naming any other coding passes as it is.
const maxContentCodings = 5
const decodeLimit = { maxOutputLength: maxAnswerSize }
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
// The static files the rstack dev preview gateway serves: every file of these types below the
// static output whose path segments are all plain names.
const contentTypes = new Map(Object.entries(staticTypes))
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

const counted = (value, maximum) => Number.isInteger(value) && value >= 1 && value <= maximum

const object = value => value !== null && typeof value === 'object' && !Array.isArray(value)

function connectionDeclarations(value) {
  if (value === undefined) return new Map()
  if (!object(value)) return undefined
  const declarations = new Map()
  for (const [name, entry] of Object.entries(value)) {
    if (!connectionName.test(name) || !object(entry) || Object.keys(entry).length !== 1
      || (entry.kind !== 'tcp' && entry.kind !== 'postgres')) return undefined
    declarations.set(name, entry.kind)
  }
  return declarations
}

function connectionReferences(refs, declarations) {
  if (!Array.isArray(refs)) return undefined
  const names = new Set()
  for (const entry of refs) {
    if (!object(entry) || Object.keys(entry).length !== 2 || typeof entry.name !== 'string'
      || typeof entry.kind !== 'string' || declarations.get(entry.name) !== entry.kind
      || names.has(entry.name)) return undefined
    names.add(entry.name)
  }
  return [...names]
}

// The functions the manifest declares, as export-preview writes them: one item per function,
// with its module at functions/<id>.mjs, the secrets it declared and its limits. Which caller
// may call a function is Session's to check, not the host's.
function functionItems(functions, declarations) {
  if (!Array.isArray(functions) || functions.length > maximumFunctions) return undefined
  const items = functions.map(item => {
    const { id, entry, secrets, timeoutSeconds, bodyBytes, concurrency } = item ?? {}
    const connections = connectionReferences(item?.connections === undefined ? [] : item.connections, declarations)
    const valid = connections && typeof id === 'string' && localId.test(id) && entry === `functions/${id}.mjs`
      && Array.isArray(secrets) && secrets.every(name => typeof name === 'string' && secretName.test(name))
      && new Set(secrets).size === secrets.length
      && !secrets.some(name => name.startsWith(connectionSecretPrefix))
      && counted(timeoutSeconds, 900) && counted(bodyBytes, maxFunctionBodySize)
      && counted(concurrency?.perCaller, 64) && counted(concurrency?.total, 256)
      && concurrency.perCaller <= concurrency.total
    return valid ? { id, secrets, connections, timeoutSeconds, bodyBytes, concurrency } : undefined
  })
  if (items.some(item => !item) || new Set(items.map(item => item.id)).size !== items.length) return undefined
  return items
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
  const connections = connectionDeclarations(manifest.connections)
  const functions = connections && functionItems(manifest.functions, connections)
  const page = previewPage(manifest.preview)
  // A relative static output with no empty, current or parent segment.
  if (!functions || !page || typeof manifest.declarationDigest !== 'string' || !digestHex.test(manifest.declarationDigest)
    || typeof manifest.serviceId !== 'string' || !localId.test(manifest.serviceId)
    || typeof manifest.staticOutput !== 'string'
    || !manifest.staticOutput.split('/').every(part => part && part !== '.' && part !== '..')) {
    throw new HostError('Use a preview bundle from rstack dev export-preview.')
  }
  const modulePaths = functions.map(({ id }) => [id, 'functions/' + id + '.mjs'])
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
    functions,
    connections,
    manifestDigest: createHash('sha256').update(manifestBytes).digest('hex'),
    declarationDigest: manifest.declarationDigest,
    serviceId: manifest.serviceId,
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

// Each function's default export is the FunctionModule defineFunction returns: its name, the
// handler the host calls with each request, and the answer to a call the host will not start.
async function functionModules(bundle, urls) {
  const modules = new Map()
  for (const { id } of bundle.functions) {
    const refused = cause =>
      new HostError('Cannot initialize function ' + id + '. Export the FunctionModule that defineFunction returns.', { cause })
    let module
    try {
      ({ default: module } = await import(urls.get(id)))
    } catch (cause) {
      if (cause instanceof HostError) throw cause
      throw refused(cause)
    }
    if (module === null || typeof module !== 'object' || module.name !== id
      || typeof module.handle !== 'function' || typeof module.notStarted !== 'function') {
      throw refused()
    }
    modules.set(id, module)
  }
  return modules
}

// One secret a function declared: the file of that name in the secrets directory, read once at
// start. A mounted secret may be a link, as Kubernetes mounts one, so the file it names is read.
async function readSecret(directory, functionId, name) {
  let file
  try {
    file = await open(join(directory, name), constants.O_RDONLY | constants.O_NONBLOCK)
  } catch (error) {
    if (error.code !== 'ENOENT') throw error
    throw new HostError(`Function ${functionId} declares the secret ${name}, and the secrets directory holds no file for it.`)
  }
  try {
    if (!(await file.stat()).isFile()) {
      throw new HostError(`Function ${functionId} declares the secret ${name}, and its file is not a regular file.`)
    }
    return (await file.readFile('utf8')).replace(/\n$/u, '')
  } finally {
    await file.close()
  }
}

// Each function's secrets: only the names it declared.
async function functionSecrets(functions, directory) {
  if (functions.some(({ secrets }) => secrets.length) && !isAbsolute(directory ?? '')) {
    throw new HostError('Use an absolute function secrets directory.')
  }
  const values = new Map()
  for (const { id, secrets } of functions) {
    const own = {}
    for (const name of secrets) own[name] = await readSecret(directory, id, name)
    values.set(id, Object.freeze(own))
  }
  return values
}

// Read only a bounded regular file. Kubernetes projects ConfigMaps and Secrets through links.
async function readConnectionJson(path, refused, ownerOnly = false) {
  try {
    const file = await open(path, constants.O_RDONLY | constants.O_NONBLOCK)
    try {
      const status = await file.stat()
      if (!status.isFile() || (ownerOnly && (
        status.uid !== process.geteuid() || !(status.mode & 0o400) || (status.mode & 0o077)
      ))) throw refused
      const buffer = Buffer.alloc(maximumConnectionBytes + 1)
      let length = 0
      while (length < buffer.length) {
        const { bytesRead } = await file.read(buffer, length, buffer.length - length, length)
        if (bytesRead === 0) break
        length += bytesRead
      }
      if (length > maximumConnectionBytes) throw refused
      return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(buffer.subarray(0, length)))
    } finally {
      await file.close()
    }
  } catch {
    // Neither parser errors nor I/O errors belong in the host's startup output.
    throw refused
  }
}

async function mountedConnections(declarations, directory, secretsDirectory) {
  if (declarations.size && !isAbsolute(directory ?? '')) {
    throw new HostError('Use an absolute function connections directory.')
  }
  if ([...declarations.values()].includes('postgres') && !isAbsolute(secretsDirectory ?? '')) {
    throw new HostError('Use an absolute function secrets directory.')
  }
  const connections = new Map()
  for (const [name, kind] of declarations) {
    const invalidMapping = new HostError(`Connection ${name} is missing a valid mapping file.`)
    const address = await readConnectionJson(join(directory, name + '.json'), invalidMapping)
    const postgres = kind === 'postgres'
    if (!object(address) || address.kind !== kind || typeof address.host !== 'string'
      || !isValidRelayHost(address.host) || !counted(address.port, 65535)
      || Object.keys(address).length !== (postgres ? 4 : 3)) throw invalidMapping
    const { host, port } = address
    const relay = `${host}:${port}`
    if (!postgres) {
      connections.set(name, { value: Object.freeze({ kind, host, port }), redact: [], relay })
      continue
    }
    const { database } = address
    if (typeof database !== 'string' || !database || !database.isWellFormed()
      || Buffer.byteLength(database) > 63 || /[\x00-\x1f\x7f]/u.test(database)) throw invalidMapping
    const invalidCredential = new HostError(`Connection ${name} is missing a valid credential file.`)
    const credential = await readConnectionJson(join(secretsDirectory, connectionSecretPrefix + name), invalidCredential, true)
    if (!object(credential) || Object.keys(credential).length !== 2
      || ![credential.user, credential.password].every(value => typeof value === 'string' && value && value.isWellFormed())) {
      throw invalidCredential
    }
    const { user, password } = credential
    const encodedPassword = encodeURIComponent(password)
    const url = `postgresql://${encodeURIComponent(user)}:${encodedPassword}@${host}:${port}/${encodeURIComponent(database)}`
    connections.set(name, {
      value: Object.freeze({ kind, url }),
      redact: [url, encodeURIComponent(url), password, encodedPassword, encodeURIComponent(encodedPassword)],
      relay,
    })
  }
  return connections
}

const diagnosticCredentials = [
  /\b(?:bearer|basic)[ \t]+[\w.~+/=-]+/u,
  /\beyJ[\w-]+\.[\w-]+\.[\w-]*/u,
  /\brsp1_[\w-]+/u,
  /\b[a-z][a-z0-9+.-]*:\/\/[^\s/?#"'<>@]+@[^\s"'<>]+/u,
]

function diagnosticScrubber(credentials) {
  const values = [...new Set(credentials.filter(Boolean))].sort((a, b) => b.length - a.length)
  const pattern = new RegExp([...diagnosticCredentials.map(pattern => pattern.source), ...values.map(RegExp.escape)].join('|'), 'giu')
  return value => value.replace(pattern, '[redacted]')
}

// A function's log: one JSON line per entry, attributed to the function. A line that holds a
// call pass is a bug in the function or its binding, so the host drops it and says so.
function functionLog(name, scrub) {
  return line => {
    let text
    let hasPass = false
    try {
      text = JSON.stringify({ ...line, function: name }, (key, value) => {
        hasPass ||= key.includes('rsp1_') || (typeof value === 'string' && value.includes('rsp1_'))
        return typeof value === 'string' ? scrub(value) : value
      })
    } catch {
      console.error(JSON.stringify({ function: name, message: 'A function log entry is not JSON.' }))
      return
    }
    if (hasPass) {
      console.error(JSON.stringify({ function: name, message: 'A function log line held a call pass and was dropped.' }))
      return
    }
    console.error(text)
  }
}

// A call gets the function's own secrets, relay endpoints, and limits. Session supplies
// the pass with the request. Only the binding consumes it.
function hostCalls(bundle, secrets, connections, productsUrl) {
  return new Map(bundle.functions.map(({ id, connections: names, timeoutSeconds, bodyBytes }) => {
    const ownSecrets = secrets.get(id)
    const ownConnections = names.map(name => [name, connections.get(name)])
    const scrub = diagnosticScrubber([...Object.values(ownSecrets), ...ownConnections.flatMap(([, item]) => item.redact)])
    const call = Object.freeze({
      productsUrl,
      secrets: ownSecrets,
      connections: Object.freeze(Object.fromEntries(ownConnections.map(([name, item]) => [name, item.value]))),
      bundleDigest: bundle.digest,
      declarationDigest: bundle.declarationDigest,
      serviceId: bundle.serviceId,
      limits: Object.freeze({ timeoutSeconds, bodyBytes }),
      log: functionLog(id, scrub),
    })
    return [id, { call, scrub }]
  }))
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

// The host's own answer outside a function call.
function hostAnswer(status, headers = {}) {
  return new Response(answers.get(status), { status, headers })
}

// The host's own answer to a call, in the shape the binding gives its problems, with the call
// id the binding exposed or the request provided and the headers every function problem carries.
// It holds no error text.
function problem(status, suffix, title, detail, callId, { outcomeUnknown = true, headers = {} } = {}) {
  const traceId = callIdHex.test(callId ?? '') ? callId : undefined
  const body = { type: problemType + suffix, title, status, code: 'function.' + suffix, detail, traceId, outcomeUnknown }
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/problem+json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff',
      ...traceId && { 'registry-call-id': traceId }, ...headers,
      ...(outcomeUnknown && { [functionOutcomeHeader]: 'unknown' }),
    },
  })
}

// The function a path names, when the bundle holds it.
function requestedFunction(request, modules) {
  const name = functionPath.exec(new URL(request.url).pathname)?.[1]
  return modules.has(name) ? name : null
}

function timeoutAnswer(caller, callId, outcomeUnknown) {
  const retryable = caller === 'machine' || caller === 'coordinator'
  return problem(retryable ? 503 : 504, 'timeout', 'Function timed out',
    'The function did not answer in time.', callId, { outcomeUnknown, headers: retryable ? { 'retry-after': '1' } : {} })
}

const bodyless = method => method === 'GET' || method === 'HEAD'

// Stops a function's answer stream without waiting for it, since its cancel callback may never
// settle. A stream that fails to stop is reported apart from the answer, with no error text.
function stopAnswer(stream, publicCall) {
  stream.cancel().catch(() => {
    if (!publicCall) console.error('The reference host could not stop a function answer.')
  })
}

class AnswerTooLarge extends Error {}

// A stream that hands out chunks at once, such as empty or one-byte chunks, resolves each read
// as a microtask and would hold the event loop until it ends. The reader yields to the event
// loop every answerYieldReads reads, so timers and the other listeners run meanwhile. Function
// code is reviewed and can hold the loop by other means: this keeps a slow answer from
// stalling the host, and is no boundary.
const answerYieldReads = 64

// A function's whole answer stream, at most 4 MiB, on either listener. The binding owns the
// call's deadline, so the host sets no timer of its own. Past the limit, the stream is stopped.
async function answerBytes(stream) {
  if (stream === null) return Buffer.alloc(0)
  const reader = stream.getReader()
  const chunks = []
  let length = 0
  let reads = 0
  let failed = false
  try {
    for (;;) {
      reads += 1
      if (reads % answerYieldReads === 0) await new Promise(resolve => setImmediate(resolve))
      const { done, value } = await reader.read().catch(error => {
        failed = true
        throw error
      })
      if (done) return Buffer.concat(chunks, length)
      if (!(value instanceof Uint8Array)) throw new TypeError('A function answer streams bytes.')
      if (value.byteLength === 0) continue
      length += value.byteLength
      if (length > maxAnswerSize) throw new AnswerTooLarge('The function answer exceeds 4 MiB.')
      chunks.push(value)
    }
  } catch (error) {
    // A stream that failed has stopped already.
    if (!failed) stopAnswer(reader)
    throw error
  }
}

// The answer bytes decoded from the content codings the answer names, outermost last.
async function decodedAnswer(bytes, contentEncoding) {
  const codings = contentEncoding ? contentEncoding.toLowerCase().split(',').map(coding => coding.trim()) : []
  if (codings.length > maxContentCodings) throw new RangeError('The function answer names too many content codings.')
  if (!codings.every(coding => answerDecoders.has(coding))) return bytes
  let decoded = bytes
  try {
    for (const coding of codings.toReversed()) decoded = await answerDecoders.get(coding)(decoded)
  } catch (error) {
    if (error?.code === 'ERR_BUFFER_TOO_LARGE') throw new AnswerTooLarge('The decoded function answer exceeds 4 MiB.')
    throw error
  }
  return decoded
}

// Scrub the binding's optional diagnostics on its failure problem. Other responses pass through.
function scrubFailureDiagnostics(body, headers, scrub) {
  if (headers.get('content-type')?.split(';', 1)[0].trim().toLowerCase() !== 'application/problem+json') return body
  let answer
  try {
    answer = JSON.parse(body.toString('utf8'))
  } catch (error) {
    if (error instanceof SyntaxError) return body
    throw error
  }
  if (answer?.code !== 'function.failed') return body
  let changed = false
  for (const name of ['detail', 'message', 'stack']) {
    if (typeof answer[name] !== 'string') continue
    const safe = scrub(answer[name])
    changed ||= safe !== answer[name]
    answer[name] = safe
  }
  return changed ? JSON.stringify(answer) : body
}

// The caller gets the function's status, headers, cookies and redirects, and its decoded body
// with failure diagnostics scrubbed. Past 4 MiB once decoded, the answer
// is 500 function.answer-too-large, and read whole but not decodable, 500 function.failed, as
// the rstack dev gateway answers both.
async function functionAnswer(response, method, requestCallId, caller, scrub) {
  if (!(response instanceof Response) || response.status < 200 || response.status > 599) {
    throw new TypeError('A function answers with a Response of status 200 to 599.')
  }
  const answerCallId = response.headers.get('registry-call-id')
  const publicCall = caller === 'public'
  const callId = publicCall ? undefined : (callIdHex.test(answerCallId ?? '') ? answerCallId : requestCallId)
  let body = null
  if (emptyStatuses.has(response.status) || method === 'HEAD') {
    if (response.body !== null) stopAnswer(response.body, publicCall)
  } else {
    let bytes
    try {
      bytes = await answerBytes(response.body)
      body = await decodedAnswer(bytes, response.headers.get('content-encoding'))
    } catch (error) {
      if (error instanceof AnswerTooLarge) {
        return problem(500, 'answer-too-large', 'Function answer too large', "The function's answer exceeds 4 MiB.", callId)
      }
      if (bytes === undefined) {
        if (error?.name === 'TimeoutError') {
          return timeoutAnswer(caller, callId, true)
        }
        throw error
      }
      return problem(500, 'failed', 'Function failed', "The function's answer could not be decoded.", callId)
    }
  }
  const headers = new Headers(response.headers)
  if (response.status === 500 && body !== null) body = scrubFailureDiagnostics(body, headers, scrub)
  for (const name of answerFraming) headers.delete(name)
  return new Response(body, { status: response.status, statusText: response.statusText, headers })
}

// The answer to a call the host will not start, from the function's own module, so a caller
// gets one body shape. If the module cannot give it, the host answers in the same shape.
function notStartedAnswer(module, request, callId, publicCall) {
  try {
    const headers = publicCall ? new Headers(request.headers) : undefined
    headers?.delete('registry-call-id')
    const answer = module.notStarted(headers === undefined ? request : new Request(request, { headers }))
    if (answer instanceof Response) return answer
    if (!publicCall) console.error('A function module answered a call it did not start with no Response.')
  } catch {
    if (!publicCall) console.error('A function module could not answer a call it did not start.')
  }
  return problem(503, 'not-started', 'Function not started', 'The function host did not start this call.', callId,
    { outcomeUnknown: false, headers: { 'retry-after': '1' } })
}

// A declined call need not wait on the functions door. The release has its own timeout.
async function releaseDeclinedCall(module, request, call, status, publicCall) {
  try {
    // A bundle compiled before this hook was added still relies on pass expiry.
    await module.releaseNotStarted?.(request, call, status)
  } catch {
    if (!publicCall) console.error('The reference host could not release a declined function call.')
  }
}

// While the host drains, each answer closes its connection once it is sent, so the listeners
// close as soon as the last answer is out.
function lastOnConnection(response) {
  const answer = new Response(response.body, response)
  answer.headers.set('connection', 'close')
  return answer
}

// This listener receives caller metadata from the gateway. The binding still
// validates the headers. Session identifies people and gives machines their
// caller kind and role, so machines of one kind and role share a caller slot.
function functionCaller(headers) {
  const fallback = { via: 'page', key: 'unknown' }
  const encoded = headers.get('registry-call-caller')
  if (!encoded || !/^[A-Za-z0-9_-]+$/u.test(encoded)) return fallback
  try {
    const identity = JSON.parse(Buffer.from(encoded, 'base64url'))
    const person = identity?.person
    if (identity?.kind === 'person' && identity.via === 'page'
      && typeof person?.issuer === 'string' && typeof person.subject === 'string') {
      return { via: 'page', key: JSON.stringify(['page', person.issuer, person.subject]) }
    }
    if (identity?.kind === 'service' && ['machine', 'coordinator'].includes(identity.via)) {
      const clientId = typeof identity.clientId === 'string' ? identity.clientId : null
      return { via: identity.via, key: JSON.stringify(['service', clientId]) }
    }
    if (identity?.kind === 'public' && identity.via === 'public' && Object.keys(identity).length === 2) {
      return { via: 'public', key: 'public' }
    }
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error
  }
  return fallback
}

// Only reviewed response content and ordinary response headers leave a public call.
function publicAnswer(response) {
  const headers = new Headers(response.headers)
  for (const name of [...headers.keys()]) {
    if (name.startsWith('registry-') || name.startsWith('x-envoy-')
      || ['authorization', 'set-cookie', 'traceparent', 'tracestate', 'baggage', 'x-request-id'].includes(name)) headers.delete(name)
  }
  headers.set('cache-control', 'no-store')
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers })
}

// One call at its public URL, with the headers the listener hands on. A slot covers reading
// the request body and collecting the answer, including an answer that reaches its deadline.
async function runFunction(host, name, request, { via: caller, key }, arrivedAt) {
  const publicCall = caller === 'public'
  const { headers } = request
  const callId = publicCall ? undefined : headers.get('registry-call-id')
  const url = new URL(request.url)
  const forwarded = body => new Request(host.publicOrigin + url.pathname + url.search, {
    method: request.method, headers, body, signal: request.signal, duplex: 'half',
  })
  const module = host.modules.get(name)
  const { call: hostCall, scrub } = host.calls.get(name)
  let publicStatus
  const call = publicCall ? Object.freeze({ ...hostCall, log: () => {},
    publicResponseStatus: new Promise(resolve => { publicStatus = resolve }),
  }) : hostCall
  const state = host.concurrency.get(name)
  const callerInFlight = state.callers.get(key) ?? 0
  if (host.draining || state.inFlight >= state.limits.total || callerInFlight >= state.limits.perCaller) {
    const declined = forwarded(null)
    const response = notStartedAnswer(module, declined, callId, publicCall)
    const answered = publicCall ? publicAnswer(response) : response
    publicStatus?.(answered.status)
    void releaseDeclinedCall(module, declined, call, answered.status, publicCall)
    if (!publicCall) host.outcome(name, caller, answered.status)
    return host.draining ? lastOnConnection(answered) : answered
  }
  state.callers.set(key, callerInFlight + 1)
  state.inFlight += 1
  host.inFlight += 1
  try {
    let answered
    let dispatched = false
    try {
      const live = forwarded(bodyless(request.method) ? null : request.body)
      const timeout = live.headers.get('registry-call-timeout')
      // The binding validates platform headers. For a valid budget, account for time already
      // spent here and let the binding time and bound the upload from its first read.
      if (/^[0-9]{1,7}$/u.test(timeout ?? '')) {
        const left = Math.ceil(arrivedAt + Number(timeout) - performance.now())
        if (left <= 0) {
          answered = timeoutAnswer(caller, callId, false)
          void releaseDeclinedCall(module, live, call, answered.status, publicCall)
        } else {
          live.headers.set('registry-call-timeout', String(left))
        }
      }
      if (answered === undefined) {
        dispatched = true
        answered = await functionAnswer(await module.handle(live, call), request.method, callId, caller, scrub)
      }
    } catch {
      // The status alone reports the failure: an error's text may hold a request value.
      answered = problem(500, 'failed', 'Function failed', 'The function failed before it answered.', callId,
        { outcomeUnknown: dispatched })
    }
    if (publicCall) {
      answered = publicAnswer(answered)
      publicStatus(answered.status)
    }
    else host.outcome(name, caller, answered.status)
    return host.draining ? lastOnConnection(answered) : answered
  } finally {
    publicStatus?.(500)
    const left = state.callers.get(key) - 1
    if (left === 0) state.callers.delete(key)
    else state.callers.set(key, left)
    state.inFlight -= 1
    host.inFlight -= 1
    if (host.draining && host.inFlight === 0) host.idle()
  }
}

// This listener is private inside the function host's namespace. Only Session's gateway reaches
// it, and only after its check has admitted the call and set its platform headers. The
// binding receives those headers with the budget remaining at dispatch.
async function gatewayCall(request, host) {
  const arrivedAt = performance.now()
  // The binding's outcome header is answer metadata.
  request.headers.delete(functionOutcomeHeader)
  const caller = functionCaller(request.headers)
  const publicCall = caller.via === 'public'
  if (publicCall) {
    for (const name of ['authorization', 'cookie', 'forwarded', 'user-agent', 'x-forwarded-for',
      'x-request-id', 'traceparent', 'tracestate', 'baggage']) request.headers.delete(name)
  }
  const name = requestedFunction(request, host.modules)
  if (!name || forbiddenMethods.has(request.method)) {
    const status = name ? 405 : 404
    if (name) void releaseDeclinedCall(host.modules.get(name), request, host.calls.get(name).call, status, publicCall)
    if (!publicCall) host.outcome(name, caller.via, status)
    return publicCall ? publicAnswer(hostAnswer(status)) : hostAnswer(status)
  }
  return runFunction(host, name, request, caller, arrivedAt)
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

// The origin the public sees, equal to Session's public origin: a scheme, a host and a port,
// with no path.
function checkedPublicOrigin(value) {
  const origin = typeof value === 'string' && URL.canParse(value) ? new URL(value) : undefined
  if (!origin || !['https:', 'http:'].includes(origin.protocol) || origin.origin !== value) {
    throw new HostError('Give the host its public origin, as scheme://host[:port], equal to Session\'s public origin.')
  }
  return value
}

// The functions door, as an address: unix:<path> or <host>:<port>.
function checkedProductsUrl(value) {
  const port = /:([0-9]{1,5})$/u.exec(value ?? '')?.[1]
  const unix = typeof value === 'string' && /^unix:\/[^\0]*$/u.test(value)
  const tcp = port !== undefined && /^[A-Za-z0-9][A-Za-z0-9.-]*:[0-9]{1,5}$/u.test(value) && Number(port) >= 1 && Number(port) <= 65_535
  if (!unix && !tcp) throw new HostError('Give the host the functions door, as unix:<path> or <host>:<port>.')
  return value
}

function listenOptions(address, port) {
  if (address === undefined) return { port }
  if (/^unix:\/[^\0]+$/u.test(address)) return { node: { path: address.slice(5) } }
  const tcp = /^([A-Za-z0-9][A-Za-z0-9.-]*):([0-9]{1,5})$/u.exec(address)
  if (tcp && Number(tcp[2]) >= 1 && Number(tcp[2]) <= 65_535) {
    return { hostname: tcp[1], port: Number(tcp[2]) }
  }
  throw new HostError('Give the function listener as unix:<path> or <host>:<port>.')
}

// Node leaves a filesystem socket behind if the process is killed. Remove it only after
// checking the owning UID and confirming that no server answers at that path.
async function clearStaleSocket(path) {
  const entry = await lstat(path).catch(error => {
    if (error.code === 'ENOENT') return null
    throw error
  })
  if (!entry) return
  if (!entry.isSocket() || entry.uid !== process.getuid()) {
    throw new HostError('The function listener path is already occupied.')
  }
  const active = await new Promise((resolve, reject) => {
    const socket = connect(path)
    socket.on('error', error => {
      if (error.code === 'ECONNREFUSED' || error.code === 'ENOENT') resolve(false)
      else reject(error)
    })
    socket.once('connect', () => {
      socket.destroy()
      resolve(true)
    })
    socket.setTimeout(1500, () => {
      socket.destroy()
      reject(new HostError('Could not verify that the previous function listener stopped.'))
    })
  })
  if (active) throw new HostError('The function listener is already serving.')
  const current = await lstat(path).catch(error => {
    if (error.code === 'ENOENT') return null
    throw error
  })
  if (!current) return
  if (current.dev !== entry.dev || current.ino !== entry.ino) {
    throw new HostError('The function listener path changed during startup.')
  }
  await unlink(path)
}

export async function startHost(directory, expectedDigest, {
  functionsPort = 8300, pagesPort = 8200, publicOrigin, productsUrl,
  secretsDir = defaultSecretsDir, connectionsDir = defaultConnectionsDir, manifestSha256,
  functionsListen, report = logOutcome,
} = {}) {
  const origin = checkedPublicOrigin(publicOrigin)
  const bundle = await readBundle(directory)
  if (bundle.digest !== expectedDigest) throw new HostError('The preview bundle digest differs from the deployment pin.')
  if (manifestSha256 !== undefined && bundle.manifestDigest !== manifestSha256) {
    throw new HostError('The preview manifest digest differs from the deployment pin.')
  }
  const functionListener = bundle.functions.length ? listenOptions(functionsListen, functionsPort) : undefined
  const door = functionListener ? checkedProductsUrl(productsUrl) : undefined
  const secrets = await functionSecrets(bundle.functions, secretsDir)
  const connections = await mountedConnections(bundle.connections, connectionsDir, secretsDir)
  if (functionListener) {
    configureEgressProxy(Array.from(connections.values(), item => item.relay), { productsDoor: door })
  }
  if (functionListener?.node) await clearStaleSocket(functionListener.node.path)
  const checked = checkedModules(bundle.root, bundle.modules)
  let modules
  try {
    modules = await functionModules(bundle, checked.urls)
  } catch (error) {
    checked.deregister()
    throw error
  }
  let idle
  const drained = new Promise(resolve => { idle = resolve })
  const host = {
    publicOrigin: origin,
    modules,
    calls: hostCalls(bundle, secrets, connections, door),
    concurrency: new Map(bundle.functions.map(({ id, concurrency }) => [id, {
      limits: concurrency, inFlight: 0, callers: new Map(),
    }])),
    outcome: outcomeReporter(report),
    draining: false,
    inFlight: 0,
    idle,
  }

  const options = { hostname: '127.0.0.1', silent: true, gracefulShutdown: false }
  // Each call reports its own failure. This answers only a fault in the host itself.
  const error = () => {
    console.error('The reference host could not answer a request.')
    return new Response(null, { status: 500 })
  }
  const functions = functionListener
    ? serve({ ...options, ...functionListener, error, fetch: request => gatewayCall(request, host) })
    : undefined
  const staticPages = serve({
    ...options, port: pagesPort, fetch: request => requestPage(request, bundle.assets, bundle.pagePath),
  })
  const listeners = functions ? [functions, staticPages] : [staticPages]
  // A host that stops answers each new call with its function's notStarted answer, lets the
  // calls in flight end, then closes its listeners once their answers are sent.
  let closing
  const close = () => {
    closing ??= (async () => {
      host.draining = true
      if (host.inFlight === 0) host.idle()
      await drained
      try {
        await Promise.all(listeners.map(listener => listener.close()))
      } finally {
        checked.deregister()
      }
    })()
    return closing
  }
  try {
    await Promise.all(listeners.map(listener => listener.ready()))
  } catch (error) {
    await Promise.allSettled(listeners.map(listener => listener.close(true)))
    checked.deregister()
    throw error
  }
  return {
    functionsOrigin: functions && !functionListener.node ? new URL(functions.url).origin : undefined,
    pagesOrigin: new URL(staticPages.url).origin,
    close,
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (process.argv[2] === '--version') {
    let version = 'development'
    try {
      version = (await readFile(new URL('./VERSION', import.meta.url), 'utf8')).trim()
    } catch (error) {
      // Running the host directly from source has no image build version.
      if (error.code !== 'ENOENT') throw error
    }
    console.log(`functions-host ${version}`)
  } else if (process.argv[2] === '--digest') {
    console.log(await bundleDigest(process.argv[3]))
  } else {
    try {
      if (Object.hasOwn(process.env, 'FUNCTION_HOST_KEY_FILE')) {
        throw new HostError("Remove FUNCTION_HOST_KEY_FILE. Coordinator calls Session's machine door.")
      }
      process.umask(0o077)
      for (const [legacy, current] of [
        ['BUSINESS_BUNDLE', 'REGISTRY_FUNCTIONS_BUNDLE'],
        ['BUSINESS_BUNDLE_SHA256', 'REGISTRY_FUNCTIONS_BUNDLE_SHA256'],
      ]) {
        if (Object.hasOwn(process.env, legacy)) throw new HostError(`Remove ${legacy} and set ${current}.`)
      }
      const host = await startHost(process.env.REGISTRY_FUNCTIONS_BUNDLE, process.env.REGISTRY_FUNCTIONS_BUNDLE_SHA256, {
        publicOrigin: process.env.REGISTRY_FUNCTIONS_PUBLIC_ORIGIN,
        productsUrl: process.env.REGISTRY_FUNCTIONS_PRODUCTS_URL,
        functionsListen: process.env.REGISTRY_FUNCTIONS_LISTEN,
        secretsDir: process.env.REGISTRY_FUNCTIONS_SECRETS_DIR || undefined,
        connectionsDir: process.env.REGISTRY_FUNCTIONS_CONNECTIONS_DIR || undefined,
        manifestSha256: process.env.REGISTRY_FUNCTIONS_MANIFEST_SHA256,
      })
      let fatal = false
      const stop = () => host.close().then(() => {
        if (fatal) process.exit(1)
      }, () => {
        console.error('The reference host could not close its listeners.')
        process.exit(1)
      })
      const fault = () => {
        if (fatal) return
        fatal = true
        console.error('The reference host is draining after an unhandled error.')
        stop()
      }
      process.once('SIGINT', stop)
      process.once('SIGTERM', stop)
      process.on('uncaughtException', fault)
      process.on('unhandledRejection', fault)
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

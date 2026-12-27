import staticTypes from './static-types.json' with { type: 'json' }
import { configureEgressProxy, isValidRelayHost } from './egress-fetch.mjs'
import {
  ManifestConnectionsError,
  MIGRATION_ERROR_CODES,
  MigrationError,
  parseManifestConnections,
  runConnectionMigrations,
} from './migrations.mjs'
import {
  STORE_CLEANUP_BATCH, STORE_STARTUP_WAIT_MS, initialiseStore, postgresStore, removeExpiredEntries, storePoolOptions,
  storeWaitMs,
} from './store.mjs'
import { createHash, randomUUID } from 'node:crypto'
import { constants, realpathSync } from 'node:fs'
import { lstat, open, readFile, readdir, realpath, unlink } from 'node:fs/promises'
import { isBuiltin, registerHooks } from 'node:module'
import { Socket, connect, isIPv6 } from 'node:net'
import { dirname, extname, isAbsolute, join, relative, resolve as resolvePath, sep } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { Client as PgClient, Pool as PgPool } from 'pg'
import { serve } from 'srvx/node'

// Session's gateway sends admitted calls to the function listener with the public path,
// /api/functions/<id> and anything below it.
const functionPath = /^\/api\/functions\/([a-z][a-z0-9_-]{0,63})(?:\/|$)/u
const localId = /^[a-z][a-z0-9_-]{0,63}$/u
const secretName = /^[a-z][a-z0-9-]{0,62}$/u
const digestHex = /^[0-9a-f]{64}$/u
const callIdHex = /^[0-9a-f]{32}$/u
const maximumFunctions = 64
const maximumFunctionTimeoutSeconds = 900
// The manifest size rstack dev export-preview accepts.
const maximumManifestBytes = 1024 * 1024
// The largest request limit a manifest can declare. The binding enforces it on the live body.
const maxFunctionBodySize = 8 * 1024 * 1024
const defaultSecretsDir = '/run/secrets/functions'
const defaultConnectionsDir = '/run/connections/functions'
const connectionSecretPrefix = 'connection-'
// The service store's mapping, credential and CA bundle file names. A connection's mapping ends
// in .json and its credential starts with connection-, so no connection name can take them.
const storeMountName = 'service-store'
// The binding's collection name rule.
const collectionName = /^[a-z](?:[a-z0-9-]{0,28}[a-z0-9])?$/u
const storeCleanupIntervalMs = 10 * 60 * 1000
const maximumConnectionBytes = 16 * 1024
const maximumCaBundleBytes = 256 * 1024
const defaultMigrationConnectTimeoutMs = 30_000
const untrustedCertificateErrorCodes = new Set([
  'ERR_TLS_CERT_ALTNAME_INVALID',
  'ERR_TLS_CERT_ALTNAME_FORMAT',
  'ERR_SSL_CERTIFICATE_VERIFY_FAILED',
  'UNABLE_TO_GET_ISSUER_CERT',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'SELF_SIGNED_CERT_IN_CHAIN',
  'CERT_HAS_EXPIRED',
  'CERT_NOT_YET_VALID',
  'CERT_REVOKED',
  'CERT_SIGNATURE_FAILURE',
  'CERT_UNTRUSTED',
  'CERT_REJECTED',
  'CERT_CHAIN_TOO_LONG',
  'INVALID_CA',
  'INVALID_PURPOSE',
  'PATH_LENGTH_EXCEEDED',
  'HOSTNAME_MISMATCH',
  'CA_MD_TOO_WEAK',
  'EE_KEY_TOO_SMALL',
  'CA_KEY_TOO_SMALL',
  'UNABLE_TO_GET_CRL',
  'CRL_HAS_EXPIRED',
  'CRL_NOT_YET_VALID',
])
const unreachableErrorCodes = new Set([
  'ECONNREFUSED',
  'ECONNRESET',
  'ECONNABORTED',
  'EPIPE',
  'ETIMEDOUT',
  'EHOSTUNREACH',
  'EHOSTDOWN',
  'ENETUNREACH',
  'ENETDOWN',
  'ENOTFOUND',
  'EAI_AGAIN',
  'EAI_NONAME',
  'EAI_FAIL',
  'ERR_SOCKET_CLOSED',
  'ERR_TLS_HANDSHAKE_TIMEOUT',
])
const pemBeginLine = /^-----BEGIN ([A-Z0-9 ]+)-----\r?$/gmu
const pemEndLine = /^-----END ([A-Z0-9 ]+)-----\r?$/gmu
const pemCertificateBlock = /^-----BEGIN CERTIFICATE-----\r?\n(?:[A-Za-z0-9+/]+\r?\n)*(?:[A-Za-z0-9+/]+={0,2}\r?\n)-----END CERTIFICATE-----\r?$/gmu
// The host's own answers outside a function call carry a short body, never error text.
const answers = new Map([[401, 'Caller required'], [404, 'Not Found'], [405, 'Method Not Allowed']])
// The methods a Fetch Request cannot carry.
const forbiddenMethods = new Set(['CONNECT', 'TRACE', 'TRACK'])
// The statuses whose answer has no body.
const emptyStatuses = new Set([204, 205, 304])
// The hop-by-hop headers stripped from a function's answer before the host frames it.
// Content-Encoding stays intact so the caller receives the original bytes and coding.
const answerHopByHop = ['connection', 'keep-alive', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade']
const problemType = 'https://id.registrystack.org/problems/registry-platform/function/'
const functionOutcomeHeader = 'registry-function-outcome'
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

// Distinct collection names, each one the store declares.
const collectionReferences = (refs, declared) => Array.isArray(refs)
  && refs.every(name => typeof name === 'string' && collectionName.test(name) && declared.includes(name))
  && new Set(refs).size === refs.length

// The service's store collections, as export-preview writes them: absent, or one or more
// distinct names. No collections means no store.
function storeCollections(store) {
  if (store === undefined) return []
  if (!object(store) || Object.keys(store).length !== 1 || !Array.isArray(store.collections)
    || store.collections.length === 0 || !collectionReferences(store.collections, store.collections)) return undefined
  return store.collections
}

// The functions the manifest declares, as export-preview writes them: one item per function,
// with its module at functions/<id>.mjs, the secrets it declared and its limits. Which caller
// may call a function is Session's to check, not the host's.
function functionItems(functions, declarations, collections) {
  if (!Array.isArray(functions) || functions.length > maximumFunctions) return undefined
  const items = functions.map(item => {
    const { id, entry, secrets, timeoutSeconds, bodyBytes, concurrency, stream } = item ?? {}
    const connections = connectionReferences(item?.connections === undefined ? [] : item.connections, declarations)
    const store = item?.store === undefined ? [] : item.store
    const valid = connections && collectionReferences(store, collections)
      && typeof id === 'string' && localId.test(id) && entry === `functions/${id}.mjs`
      && Array.isArray(secrets) && secrets.every(name => typeof name === 'string' && secretName.test(name))
      && new Set(secrets).size === secrets.length
      && !secrets.some(name => name.startsWith(connectionSecretPrefix))
      && !(collections.length > 0 && secrets.includes(storeMountName))
      && counted(timeoutSeconds, maximumFunctionTimeoutSeconds) && counted(bodyBytes, maxFunctionBodySize)
      && counted(concurrency?.perCaller, 64) && counted(concurrency?.total, 256)
      && concurrency.perCaller <= concurrency.total
    if (!valid) return undefined
    const limits = { timeoutSeconds, bodyBytes }
    if (stream !== undefined) {
      if (!object(stream) || Object.keys(stream).length !== 3
        || !counted(stream.idleSeconds, maximumFunctionTimeoutSeconds)
        || !counted(stream.maximumSeconds, maximumFunctionTimeoutSeconds) || stream.maximumSeconds < timeoutSeconds
        || typeof stream.productCalls !== 'boolean') return undefined
      limits.stream = Object.freeze(stream)
    }
    return { id, secrets, connections, store, concurrency, limits: Object.freeze(limits) }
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
  let manifestConnections
  try {
    manifestConnections = parseManifestConnections(manifest.connections)
  } catch (error) {
    if (error instanceof ManifestConnectionsError) manifestConnections = undefined
    else throw error
  }
  const connections = manifestConnections?.connections
  const collections = storeCollections(manifest.store)
  const functions = connections && collections && functionItems(manifest.functions, connections, collections)
  const page = previewPage(manifest.preview)
  // A relative static output with no empty, current or parent segment.
  if (!functions || !page || typeof manifest.declarationDigest !== 'string' || !digestHex.test(manifest.declarationDigest)
    || typeof manifest.serviceId !== 'string' || !localId.test(manifest.serviceId)
    || typeof manifest.staticOutput !== 'string'
    || !manifest.staticOutput.split('/').every(part => part && part !== '.' && part !== '..')
    || (manifestConnections.migrations.size > 0
      && (manifest.staticOutput === 'migrations' || manifest.staticOutput.startsWith('migrations/')))) {
    throw new HostError('Use a preview bundle from rstack dev export-preview.')
  }
  const modulePaths = functions.map(({ id }) => [id, 'functions/' + id + '.mjs'])
  const assetPaths = staticRoutes(paths, manifest.staticOutput)
  const migrationPaths = manifestConnections.migrationPaths
  const retained = new Map()
  const required = new Set([...modulePaths, ...assetPaths].map(([, path]) => path))
  // The page is one of the files the host serves, as the rstack dev gateway requires. One the
  // bundle holds outside them would answer 404 at /.
  if (!assetPaths.some(([route]) => route === page)) {
    const pagePath = join(manifest.staticOutput, page)
    if (paths.includes(pagePath)) throw new HostError('The preview page is a file the host does not serve.')
    required.add(pagePath)
  }
  for (const path of migrationPaths) {
    if (required.has(path)) throw new HostError('Use a preview bundle from rstack dev export-preview.')
    required.add(path)
  }
  // Use only the bytes hashed here for the manifest, modules, served assets and inventoried migrations.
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
    manifestConnections,
    storeDeclared: collections.length > 0,
    migrationBytes: new Map(migrationPaths.map(path => [path, retained.get(path)])),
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
async function readBoundedFile(path, maxBytes, refused, { ownerOnly = false } = {}) {
  try {
    const file = await open(path, constants.O_RDONLY | constants.O_NONBLOCK)
    try {
      const status = await file.stat()
      if (!status.isFile() || (ownerOnly && (
        status.uid !== process.geteuid() || !(status.mode & 0o400) || (status.mode & 0o077)
      ))) throw refused
      const buffer = Buffer.alloc(maxBytes + 1)
      let length = 0
      while (length < buffer.length) {
        const { bytesRead } = await file.read(buffer, length, buffer.length - length, length)
        if (bytesRead === 0) break
        length += bytesRead
      }
      if (length > maxBytes) throw refused
      return new TextDecoder('utf-8', { fatal: true }).decode(buffer.subarray(0, length))
    } finally {
      await file.close()
    }
  } catch {
    // Neither parser errors nor I/O errors belong in the host's startup output.
    throw refused
  }
}

async function readConnectionJson(path, refused, ownerOnly = false) {
  const text = await readBoundedFile(path, maximumConnectionBytes, refused, { ownerOnly })
  try {
    return JSON.parse(text)
  } catch {
    throw refused
  }
}

async function readConnectionCaBundle(path, refused) {
  const text = await readBoundedFile(path, maximumCaBundleBytes, refused)
  if (!text || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/u.test(text) || text.includes('PRIVATE KEY')) {
    throw refused
  }
  const begins = [...text.matchAll(pemBeginLine)]
  const ends = [...text.matchAll(pemEndLine)]
  const blocks = [...text.matchAll(pemCertificateBlock)]
  if (begins.length === 0 || begins.length !== ends.length || blocks.length !== begins.length
    || begins.some(match => match[1] !== 'CERTIFICATE')
    || ends.some(match => match[1] !== 'CERTIFICATE')) {
    throw refused
  }
  return text
}

function parseIpv6Groups(host) {
  if (!/^[0-9a-f:]+$/u.test(host) || !isIPv6(host)) return null
  const halves = host.split('::')
  if (halves.length > 2) return null
  const left = halves[0] ? halves[0].split(':') : []
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : []
  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0
  if (missing < 0) return null
  const groups = [...left, ...Array(missing).fill('0'), ...right]
  if (groups.length !== 8) return null
  return groups.map(part => Number.parseInt(part, 16))
}

function isBlockedIpv6(groups) {
  const [g0, g1, g2, g3, g4, g5] = groups
  return (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && (g5 === 0 || g5 === 0xffff))
    || (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0)
    || (g0 === 0x0064 && g1 === 0xff9b && ((g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) || g2 === 0x0001))
    || g0 === 0x2002
    || (g0 === 0xfd00 && g1 === 0x0ec2)
    || (g0 & 0xffc0) === 0xfe80
    || (g0 & 0xff00) === 0xff00
}

function isValidServerName(value) {
  if (typeof value !== 'string') return false
  if (isValidRelayHost(value)) return true
  const groups = parseIpv6Groups(value)
  return groups !== null && !isBlockedIpv6(groups)
}

function expectedConnectionCaBundleFile(secretsDirectory, name) {
  return join(secretsDirectory, `${connectionSecretPrefix}${name}-ca.pem`)
}

// A mapping file's address. A postgres mapping names its CA bundle only at expectedCaFile.
function parseConnectionMapping(kind, address, expectedCaFile, refused) {
  if (!object(address) || !Object.hasOwn(address, 'kind') || address.kind !== kind
    || !Object.hasOwn(address, 'host') || typeof address.host !== 'string'
    || !isValidRelayHost(address.host)
    || !Object.hasOwn(address, 'port') || !counted(address.port, 65535)) {
    throw refused
  }
  const { host, port } = address
  const relay = `${host}:${port}`
  if (kind === 'tcp') {
    if (Object.keys(address).length !== 3) throw refused
    return Object.freeze({ kind, host, port, relay })
  }
  if (kind !== 'postgres') throw refused
  const hasCaBundleFile = Object.hasOwn(address, 'caBundleFile')
  if (Object.keys(address).length !== (hasCaBundleFile ? 6 : 5)) throw refused
  if (!Object.hasOwn(address, 'database')) throw refused
  const { database } = address
  if (typeof database !== 'string' || !database || !database.isWellFormed()
    || Buffer.byteLength(database) > 63 || /[\x00-\x1f\x7f]/u.test(database)) {
    throw refused
  }
  if (!Object.hasOwn(address, 'serverName') || !isValidServerName(address.serverName)) throw refused
  if (hasCaBundleFile && address.caBundleFile !== expectedCaFile) throw refused
  return Object.freeze({
    kind, host, port, relay, database, serverName: address.serverName,
    ...(hasCaBundleFile && { caBundleFile: expectedCaFile }),
  })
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
    const mapping = parseConnectionMapping(kind, address, expectedConnectionCaBundleFile(secretsDirectory, name), invalidMapping)
    if (kind !== 'postgres') {
      connections.set(name, {
        value: Object.freeze({ kind, host: mapping.host, port: mapping.port }),
        redact: [],
        relay: mapping.relay,
      })
      continue
    }
    const { target, redact } = await postgresTarget(`Connection ${name}`, mapping, join(secretsDirectory, connectionSecretPrefix + name))
    const { user, password, ca } = target
    const tls = Object.freeze({
      serverName: mapping.serverName,
      ...(ca !== undefined && { ca }),
    })
    connections.set(name, {
      value: Object.freeze({
        kind,
        host: mapping.host,
        port: mapping.port,
        database: mapping.database,
        user,
        password,
        tls,
      }),
      redact,
      relay: mapping.relay,
      migration: target,
    })
  }
  return connections
}

// A PostgreSQL mapping's credential and CA bundle, read as the mapping names them, with the
// spellings of the password a diagnostic may hold.
async function postgresTarget(subject, mapping, credentialPath) {
  const invalidCredential = new HostError(`${subject} is missing a valid credential file.`)
  const credential = await readConnectionJson(credentialPath, invalidCredential, true)
  if (!object(credential) || Object.keys(credential).length !== 2
    || ![credential.user, credential.password].every(value => typeof value === 'string' && value && value.isWellFormed())) {
    throw invalidCredential
  }
  let ca
  if (mapping.caBundleFile !== undefined) {
    const invalidCaBundle = new HostError(`${subject} is missing a valid CA bundle file.`)
    ca = await readConnectionCaBundle(mapping.caBundleFile, invalidCaBundle)
  }
  const { user, password } = credential
  const encodedPassword = encodeURIComponent(password)
  const urlPassword = Object.assign(new URL('postgresql://host'), { password }).password
  return {
    target: Object.freeze({
      host: mapping.host,
      port: mapping.port,
      database: mapping.database,
      user,
      password,
      serverName: mapping.serverName,
      ...(ca !== undefined && { ca }),
    }),
    redact: [
      password,
      encodedPassword,
      encodeURIComponent(encodedPassword),
      urlPassword,
      encodeURIComponent(urlPassword),
    ],
  }
}

// The service store's mount, under its own names in the connections and secrets directories.
async function mountedStore(directory, secretsDirectory) {
  if (!isAbsolute(directory ?? '')) throw new HostError('Use an absolute function connections directory.')
  if (!isAbsolute(secretsDirectory ?? '')) throw new HostError('Use an absolute function secrets directory.')
  const invalidMapping = new HostError('The service store is missing a valid mapping file.')
  const address = await readConnectionJson(join(directory, storeMountName), invalidMapping)
  const mapping = parseConnectionMapping('postgres', address, join(secretsDirectory, storeMountName + '-ca.pem'), invalidMapping)
  const { target, redact } = await postgresTarget('The service store', mapping, join(secretsDirectory, storeMountName))
  return { target, redact, relay: mapping.relay }
}

// Connects TCP to the mapped relay while pg.Client uses the upstream serverName for TLS
// verification and DNS-only SNI (pg sets options.servername from config.host when not an IP).
class RelaySocket extends Socket {
  #host
  #port
  constructor(host, port) {
    super()
    this.#host = host
    this.#port = port
  }
  connect() {
    return super.connect(this.#port, this.#host)
  }
}

function errorCodes(error) {
  const codes = new Set()
  const seen = new Set()
  const visit = current => {
    if (!current || typeof current !== 'object' || seen.has(current)) return
    seen.add(current)
    if (typeof current.code === 'string') codes.add(current.code)
    if (Array.isArray(current.errors)) {
      for (const nested of current.errors) visit(nested)
    }
    if (current.cause) visit(current.cause)
  }
  visit(error)
  return codes
}

const untrustedCertificate = error => [...errorCodes(error)].some(code => untrustedCertificateErrorCodes.has(code))

const unreachable = error => [...errorCodes(error)].some(code => unreachableErrorCodes.has(code))
  || error?.message === 'Connection terminated unexpectedly'
  || error?.message === 'timeout expired'
  // How a pg pool reports its connection timeout.
  || error?.message === 'Connection terminated due to connection timeout'

function classifyMigrationConnectError(name, error, hasCaBundle) {
  if (untrustedCertificate(error)) {
    const keyHint = `(connections.${name}.caBundleRef with Compose, functions.connections.${name}.caBundleKey in the chart)`
    const message = hasCaBundle
      ? `Connection ${name}: the database certificate is not valid for the mapped host or not issued by the configured CA bundle. Check that the bundle ${keyHint} holds the database's CA and that the certificate names the mapped host.`
      : `Connection ${name}: the database certificate is not valid for the mapped host or not issued by a trusted authority. Set the connection's CA bundle to the database's CA ${keyHint}, or fix the certificate.`
    return new MigrationError(
      'migrations.untrusted-certificate',
      message,
      { connection: name },
    )
  }
  if (unreachable(error)) {
    return new MigrationError(
      'migrations.unreachable',
      `Connection ${name}: the host could not reach the database through its relay. Check that the relay and the database are running.`,
      { connection: name },
    )
  }
  return new MigrationError(
    MIGRATION_ERROR_CODES.failed,
    `Could not connect to connection ${name} for migrations.`,
    { connection: name },
  )
}

// The driver options for a mapped PostgreSQL target: verified TLS against the upstream
// serverName, with the socket from stream connected to the mapped relay.
function verifiedPgOptions(target, stream) {
  return {
    host: target.serverName,
    port: target.port,
    database: target.database,
    user: target.user,
    password: target.password,
    sslnegotiation: 'postgres',
    connectionTimeoutMillis: defaultMigrationConnectTimeoutMs,
    stream,
    ssl: {
      rejectUnauthorized: true,
      ...(target.ca !== undefined && { ca: target.ca }),
    },
  }
}

async function connectMigrationClient(name, target) {
  let relaySocket
  const client = new PgClient(verifiedPgOptions(target, () => {
    relaySocket = new RelaySocket(target.host, target.port)
    return relaySocket
  }))
  let asyncError
  let asyncErrorReported = false
  const destroyStreams = () => {
    client.connection?.stream?.destroy()
    relaySocket?.destroy()
  }
  // Capture asynchronous client errors (such as unsolicited backend errors or socket
  // drops) so migrations fail closed without leaking raw driver text or crashing.
  client.on('error', () => {
    asyncError ??= new MigrationError(
      MIGRATION_ERROR_CODES.failed,
      `Connection ${name}: the database connection failed during migrations.`,
      { connection: name },
    )
    destroyStreams()
  })
  try {
    await client.connect()
  } catch (error) {
    // Do not await client.end() after a failed connect: pg leaves the raw socket open
    // or already closed while waiting forever on its 'end' event.
    destroyStreams()
    throw classifyMigrationConnectError(name, error, target.ca !== undefined)
  }
  if (asyncError !== undefined) {
    destroyStreams()
    throw asyncError
  }
  return Object.freeze({
    async query(...args) {
      if (asyncError !== undefined) {
        asyncErrorReported = true
        throw asyncError
      }
      try {
        const result = await client.query(...args)
        if (asyncError !== undefined) {
          asyncErrorReported = true
          throw asyncError
        }
        return result
      } catch (error) {
        if (asyncError !== undefined) {
          asyncErrorReported = true
          throw asyncError
        }
        throw error
      }
    },
    async end() {
      try {
        if (asyncError !== undefined) destroyStreams()
        await client.end()
      } finally {
        destroyStreams()
      }
      if (asyncError !== undefined && !asyncErrorReported) {
        asyncErrorReported = true
        throw asyncError
      }
    },
  })
}

// The service store's pool, on the same verified TLS and relay as a provided connection, with
// every wait bounded by waitMs and a new connection by at most the host's connect bound.
function storePool(target, waitMs) {
  return new PgPool({
    ...verifiedPgOptions(target, () => new RelaySocket(target.host, target.port)),
    ...storePoolOptions(waitMs),
  })
}

// A store that cannot open is named, never with the driver's text.
function storeOpenError(error, hasCaBundle, otherwise) {
  if (untrustedCertificate(error)) {
    return new HostError(hasCaBundle
      ? "The service store: the database certificate is not valid for the mapped host or not issued by the configured CA bundle. Check that the store's CA bundle holds the database's CA and that the certificate names the mapped host."
      : "The service store: the database certificate is not valid for the mapped host or not issued by a trusted authority. Set the store's CA bundle to the database's CA, or fix the certificate.")
  }
  if (unreachable(error)) {
    return new HostError('The service store: the host could not reach the database through its relay. Check that the relay and the database are running.')
  }
  return new HostError(otherwise)
}

// Removes expired entries one batch at a time until a batch is not full.
async function removeExpired(pool) {
  while (await removeExpiredEntries(pool) === STORE_CLEANUP_BATCH) {
    // Another full batch may follow.
  }
}

// The host side of ctx.store as a function gets it: the four operations and no driver. A failure
// reaches the function, and the host's log, with no driver text.
function functionStore(store) {
  const operation = name => async (...args) => {
    try {
      return await store[name](...args)
    } catch {
      console.error('The service store did not answer a function.')
      throw new Error('The service store did not answer.')
    }
  }
  return Object.freeze({ get: operation('get'), put: operation('put'), delete: operation('delete'), list: operation('list') })
}

async function openStorePool(mount, connect, waitMs) {
  const pool = await connect(mount.target, target => storePool(target, waitMs))
  pool.on('error', () => console.error('The service store lost an idle connection.'))
  return pool
}

const endStorePool = pool => pool.end().catch(() => console.error('The service store could not close its connections.'))

// Opens the service store before the host serves: its layout, then the expired entries, on a pool
// of their own under the startup bound, so a function deadline neither holds startup longer nor
// fails it sooner. The store then serves, and removes expired entries every ten minutes, on a pool
// bounded by waitMs. A store that cannot open ends its pool. Closing stops the removal, waits for
// one under way and ends the pool.
async function openStore(mount, connect, waitMs) {
  const opening = await openStorePool(mount, connect, STORE_STARTUP_WAIT_MS)
  const hasCaBundle = mount.target.ca !== undefined
  try {
    await initialiseStore(opening).catch(error => {
      throw storeOpenError(error, hasCaBundle, 'The service store could not create its layout.')
    })
    await removeExpired(opening).catch(error => {
      throw storeOpenError(error, hasCaBundle, 'The service store could not remove expired entries.')
    })
  } finally {
    await endStorePool(opening)
  }
  const pool = await openStorePool(mount, connect, waitMs)
  const end = () => endStorePool(pool)
  let removing = Promise.resolve()
  const timer = setInterval(() => {
    removing = removing.then(() => removeExpired(pool))
      .catch(() => console.error('The service store could not remove expired entries.'))
  }, storeCleanupIntervalMs)
  let closing
  return {
    store: functionStore(postgresStore(pool)),
    redact: mount.redact,
    close: () => closing ??= (async () => {
      clearInterval(timer)
      await removing
      await end()
    })(),
  }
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

// A call gets the function's own secrets, relay endpoints, and limits, and the service store
// when it lists a collection. Session supplies the pass with the request. Only the binding
// consumes it.
function hostCalls(bundle, secrets, connections, productsUrl, store) {
  return new Map(bundle.functions.map(({ id, connections: names, store: collections, limits }) => {
    const ownSecrets = secrets.get(id)
    const ownConnections = names.map(name => [name, connections.get(name)])
    const ownStore = collections.length > 0 ? store : undefined
    const scrub = diagnosticScrubber([
      ...Object.values(ownSecrets), ...ownConnections.flatMap(([, item]) => item.redact), ...ownStore?.redact ?? [],
    ])
    const call = Object.freeze({
      productsUrl,
      secrets: ownSecrets,
      connections: Object.freeze(Object.fromEntries(ownConnections.map(([name, item]) => [name, item.value]))),
      ...(ownStore && { store: ownStore.store }),
      bundleDigest: bundle.digest,
      declarationDigest: bundle.declarationDigest,
      serviceId: bundle.serviceId,
      limits,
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

// The ways Session names a service caller: a machine, Coordinator or a verified webhook delivery.
// A service caller's timeout is retryable, as the binding answers it.
const serviceVias = new Set(['machine', 'coordinator', 'webhook'])

function timeoutAnswer(caller, callId, outcomeUnknown) {
  const retryable = serviceVias.has(caller)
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

class ProblemTooLarge extends Error {}

// A stream that hands out chunks at once, such as empty or one-byte chunks, resolves each read
// as a microtask and would hold the event loop until it ends. The reader yields to the event
// loop every answerYieldReads reads, so timers and the other listeners run meanwhile. Function
// code is reviewed and can hold the loop by other means: this keeps a slow answer from
// stalling the host, and is no boundary.
const answerYieldReads = 64

// The binding owns the whole-answer deadline. Read through the first byte here so a failure
// before it can still become a problem. Only a problem to scrub needs the whole body.
async function answerBody(stream, request, publicCall, problemLimit) {
  const reader = stream.getReader()
  let cancelled = false
  const cancel = () => {
    cancelled = true
    stopAnswer(reader, publicCall)
    reader.releaseLock()
  }
  let reads = 0
  async function next() {
    for (;;) {
      reads += 1
      if (reads % answerYieldReads === 0) await new Promise(resolve => setImmediate(resolve))
      if (cancelled) return null
      const { done, value } = await reader.read()
      if (done) return null
      if (!(value instanceof Uint8Array)) {
        cancel()
        throw new TypeError('A function answer streams bytes.')
      }
      if (value.byteLength) return value
    }
  }

  // Until srvx takes the stream, a disconnect must also interrupt a pending first read.
  const { signal } = request
  signal.addEventListener('abort', cancel, { once: true })
  let streaming = false
  try {
    if (signal.aborted) cancel()
    if (problemLimit !== undefined) {
      const chunks = []
      let length = 0
      for (;;) {
        const chunk = await next()
        if (chunk === null) return Buffer.concat(chunks, length)
        length += chunk.byteLength
        if (length > problemLimit) {
          cancel()
          throw new ProblemTooLarge()
        }
        chunks.push(chunk)
      }
    }

    const first = await next()
    if (first === null) return null
    // srvx reads again only when the socket drains. A cut must close the connection
    // even while that read is paused, without a final chunk or a second answer.
    const { res } = request.runtime.node
    streaming = true
    return new ReadableStream({
      start(controller) {
        controller.enqueue(first)
        reader.closed.catch(error => {
          controller.error(error)
          reader.releaseLock()
          res.destroy()
        })
      },
      async pull(controller) {
        const chunk = await next()
        if (cancelled) return
        if (chunk === null) {
          reader.releaseLock()
          controller.close()
        } else {
          controller.enqueue(chunk)
        }
      },
      cancel,
    }, { highWaterMark: 0 })
  } finally {
    signal.removeEventListener('abort', cancel)
    if (!streaming && !cancelled) reader.releaseLock()
  }
}

// Only an unencoded answer (absent Content-Encoding, or identity) is parsed for failure
// diagnostic scrubbing; encoded answers pass through untouched.
function unencodedAnswer(headers) {
  const encoding = headers.get('content-encoding')
  if (encoding === null) return true
  return encoding.split(',').every(value => !value.trim() || value.trim().toLowerCase() === 'identity')
}

// Scrub the binding's optional diagnostics on its unencoded failure problem. Other responses
// pass through untouched.
function scrubFailureDiagnostics(body, scrub) {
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
  return changed ? Buffer.from(JSON.stringify(answer)) : body
}

// The caller gets the function's status, headers, cookies, redirects and Content-Encoding, with
// the original bytes as received and unencoded 500 failure diagnostics scrubbed.
async function functionAnswer(response, request, requestCallId, caller, scrub, bodyBytes) {
  if (!(response instanceof Response) || response.status < 200 || response.status > 599) {
    throw new TypeError('A function answers with a Response of status 200 to 599.')
  }
  const answerCallId = response.headers.get('registry-call-id')
  const publicCall = caller === 'public'
  const callId = publicCall ? undefined : (callIdHex.test(answerCallId ?? '') ? answerCallId : requestCallId)
  const headers = new Headers(response.headers)
  for (const name of answerHopByHop) headers.delete(name)
  let body = null
  if (emptyStatuses.has(response.status) || request.method === 'HEAD') {
    if (response.body !== null) stopAnswer(response.body, publicCall)
    headers.delete('content-length')
    if (response.status === 205) headers.set('content-length', '0')
  } else if (response.body !== null) {
    const inspect = response.status === 500 && unencodedAnswer(headers)
      && headers.get('content-type')?.split(';', 1)[0].trim().toLowerCase() === 'application/problem+json'
    try {
      body = await answerBody(response.body, request, publicCall, inspect ? bodyBytes : undefined)
      if (inspect) {
        const safe = scrubFailureDiagnostics(body, scrub)
        if (safe !== body) headers.delete('content-length')
        body = safe
      }
    } catch (error) {
      if (error instanceof ProblemTooLarge) {
        return problem(500, 'failed', 'Function failed', 'The function failed before it answered.', callId)
      }
      if (error?.name === 'TimeoutError') {
        return timeoutAnswer(caller, callId, true)
      }
      throw error
    }
  }
  request.runtime.node.res.strictContentLength = headers.has('content-length')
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
  return notStartedProblem(callId)
}

function notStartedProblem(callId) {
  return problem(503, 'not-started', 'Function not started', 'The function host did not start this call.', callId,
    { outcomeUnknown: false, headers: { 'retry-after': '1' } })
}

// Before initialization the host can name a reviewed function, but cannot call
// its binding or release a pass. Leave anonymous probes and unknown routes opaque.
function startingAnswer(request, declared, outcome) {
  const name = requestedFunction(request, declared)
  const caller = functionCaller(request.headers)
  if (!name || caller.key === 'unknown' || forbiddenMethods.has(request.method)) {
    return new Response(null, {
      status: 503, headers: { connection: 'close', 'cache-control': 'no-store', 'retry-after': '1' },
    })
  }
  if (caller.via === 'public') return lastOnConnection(notStartedProblem())
  outcome(name, caller.via, 503)
  return lastOnConnection(notStartedProblem(request.headers.get('registry-call-id')))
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
// validates the headers. Session identifies people and names each service
// caller's client, so the calls of one client share a caller slot. Every
// webhook delivery names the one client `webhook`.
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
    if (identity?.kind === 'service' && serviceVias.has(identity.via)) {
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
// the request body and sending the answer, including an answer that reaches its deadline.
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
        // The generated binding times the call from this budget. A stale gateway
        // must not extend a pinned deployment's reviewed first-byte deadline.
        const budget = host.pinned ? Math.min(Number(timeout), call.limits.timeoutSeconds * 1_000) : Number(timeout)
        const left = Math.ceil(arrivedAt + budget - performance.now())
        if (left <= 0) {
          answered = timeoutAnswer(caller, callId, false)
          void releaseDeclinedCall(module, live, call, answered.status, publicCall)
        } else {
          live.headers.set('registry-call-timeout', String(left))
        }
      }
      if (answered === undefined) {
        dispatched = true
        answered = await functionAnswer(await module.handle(live, call), request, callId, caller, scrub, call.limits.bodyBytes)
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
    const release = () => {
      const left = state.callers.get(key) - 1
      if (left === 0) state.callers.delete(key)
      else state.callers.set(key, left)
      state.inFlight -= 1
      host.inFlight -= 1
      if (host.draining && host.inFlight === 0) host.idle()
    }
    // A ServerResponse closes once, after delivery or on disconnect. The caller
    // may already have left while the binding was preparing its answer.
    const { res } = request.runtime.node
    if (res.closed) release()
    else res.once('close', release)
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

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href

function closeFailed() {
  console.error('The reference host could not close its listeners.')
  process.exit(1)
}

export async function startHost(directory, expectedDigest, {
  functionsPort = 8300, pagesPort = 8200, publicOrigin, productsUrl,
  secretsDir = defaultSecretsDir, connectionsDir = defaultConnectionsDir, manifestSha256, declarationSha256,
  functionsListen, report = logOutcome, connectMigration = connectMigrationClient, connectStore = (target, pool) => pool(target),
} = {}) {
  const origin = checkedPublicOrigin(publicOrigin)
  const bundle = await readBundle(directory)
  if (bundle.digest !== expectedDigest) throw new HostError('The preview bundle digest differs from the deployment pin.')
  // The compiler's deploymentDeclarationDigest is the export's declarationDigest.
  // Check the same retained bytes we import, before acquiring any service authority.
  const pinned = declarationSha256 !== undefined
  if ((pinned || manifestSha256 !== undefined) && bundle.manifestDigest !== manifestSha256) {
    throw new HostError('The preview manifest digest differs from the deployment pin.')
  }
  const functionListener = bundle.functions.length ? listenOptions(functionsListen, functionsPort) : undefined
  if (pinned) {
    if (bundle.declarationDigest !== declarationSha256) {
      throw new HostError('The service declaration digest differs from the deployment pin.')
    }
    if (!functionListener) throw new HostError('The pinned deployment requires at least one function.')
    if (!functionListener.node && functionsListen !== '127.0.0.1:8300') {
      throw new HostError('Set the private function listener to unix:<path> or 127.0.0.1:8300 behind the gateway.')
    }
  }
  const door = functionListener ? checkedProductsUrl(productsUrl) : undefined
  const options = { hostname: '127.0.0.1', silent: true, gracefulShutdown: false }
  const outcome = outcomeReporter(report)
  const concurrency = new Map(bundle.functions.map(({ id, concurrency }) => [id, {
    limits: concurrency, inFlight: 0, callers: new Map(),
  }]))
  let host
  const listen = () => serve({
    ...options, ...functionListener,
    fetch: request => host ? gatewayCall(request, host) : startingAnswer(request, concurrency, outcome),
    // Each call reports its own failure. This answers only a fault in the host itself.
    error() {
      console.error('The reference host could not answer a request.')
      return new Response(null, { status: 500 })
    },
  })
  // Bind once before acquiring any credentials or running reviewed code. Probing a
  // Unix socket and unlinking it could displace another owner between the two.
  let functions
  // Only the CLI owns process signals. A module import may never settle, so
  // close the reserved socket without waiting for initialization or unlinking a path.
  const stopStarting = () => functions.close(true).then(() => process.exit(0), closeFailed)
  const { promise: drained, resolve: idle } = Promise.withResolvers()
  let initialized, staticPages
  try {
    if (pinned) {
      if (isMain && functionListener.node) {
        process.once('SIGINT', stopStarting)
        process.once('SIGTERM', stopStarting)
      }
      functions = listen()
      try {
        await functions.ready()
      } catch (error) {
        if (error.code !== 'EADDRINUSE') throw error
        throw new HostError('The private function listener is already serving or occupied. Verify the previous owner stopped before removing a stale socket.')
      }
    }
    initialized = await initializeFunctions(bundle, door, {
      secretsDir, connectionsDir, connectMigration, connectStore,
      staleSocket: pinned ? undefined : functionListener?.node?.path,
    })
    if (functionListener) functions ??= listen()
    staticPages = serve({
      ...options, port: pagesPort, fetch: request => requestPage(request, bundle.assets, bundle.pagePath),
    })
    await Promise.all([functions?.ready(), staticPages.ready()])
    host = {
      publicOrigin: origin, pinned, modules: initialized.modules, calls: initialized.calls,
      concurrency, outcome,
      draining: false,
      inFlight: 0,
      idle,
    }
  } catch (error) {
    await Promise.allSettled([functions?.close(true), staticPages?.close(true)])
    initialized?.checked.deregister()
    await initialized?.store?.close()
    throw error
  } finally {
    process.off('SIGINT', stopStarting)
    process.off('SIGTERM', stopStarting)
  }
  // A host that stops answers each new call with its function's notStarted answer, lets the
  // calls in flight end, then closes its listeners once their answers are sent.
  let closing
  const close = () => {
    closing ??= (async () => {
      host.draining = true
      if (host.inFlight === 0) host.idle()
      await drained
      try {
        await Promise.all([functions?.close(), staticPages.close()])
      } finally {
        initialized.checked.deregister()
        await initialized.store?.close()
      }
    })()
    return closing
  }
  return {
    functionsOrigin: functions && !functionListener.node ? new URL(functions.url).origin : undefined,
    pagesOrigin: new URL(staticPages.url).origin,
    close,
  }
}

async function initializeFunctions(bundle, door, { secretsDir, connectionsDir, connectMigration, connectStore, staleSocket }) {
  const secrets = await functionSecrets(bundle.functions, secretsDir)
  const connections = await mountedConnections(bundle.connections, connectionsDir, secretsDir)
  // A declared store needs its mapping whether or not a function lists a collection.
  const storeMount = bundle.storeDeclared ? await mountedStore(connectionsDir, secretsDir) : undefined
  if (door) {
    const relays = [...Array.from(connections.values(), item => item.relay), ...storeMount ? [storeMount.relay] : []]
    configureEgressProxy(relays, { productsDoor: door })
  }
  await runConnectionMigrations(bundle.manifestConnections, bundle.migrationBytes, {
    connect: name => connectMigration(name, connections.get(name).migration, connectMigrationClient),
  })
  if (staleSocket) await clearStaleSocket(staleSocket)
  const store = storeMount && await openStore(storeMount, connectStore, storeWaitMs(bundle.functions))
  let checked
  try {
    checked = checkedModules(bundle.root, bundle.modules)
    const modules = await functionModules(bundle, checked.urls)
    return { modules, checked, store, calls: hostCalls(bundle, secrets, connections, door, store) }
  } catch (error) {
    checked?.deregister()
    await store?.close()
    throw error
  }
}

if (isMain) {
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
        declarationSha256: process.env.REGISTRY_FUNCTIONS_DECLARATION_SHA256,
      })
      let fatal = false
      const stop = () => host.close().then(() => {
        if (fatal) process.exit(1)
      }, closeFailed)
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
      const message = error instanceof HostError || error instanceof MigrationError
        ? error.message
        : 'The reference host could not load its checked bundle or start its private listeners.'
      // The error code (for example ENOENT or EADDRINUSE) names the cause without file contents.
      console.error(error?.code ? `${message} (${error.code})` : message)
      // Functions may already be imported here, and one that holds a timer or a listener would
      // keep a host that serves nothing alive.
      process.exit(1)
    }
  }
}

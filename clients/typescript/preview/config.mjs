import { createHash } from 'node:crypto'
import { lstat, readFile } from 'node:fs/promises'
import { SocketAddress, isIP } from 'node:net'
import { basename, dirname, isAbsolute, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { isDeepStrictEqual } from 'node:util'
import packageMetadata from '../package.json' with { type: 'json' }
import { validateManifestConnections } from './migrations.mjs'

export const schema = 'registry-stack.local-service-preview/v1'
export const versionLine = 'registry-preview ' + packageMetadata.version
export const configEnvironment = 'RSTACK_PREVIEW_CONFIG'
export const healthPath = '/_rstack/ready'
export const localId = /^[a-z][a-z0-9_-]{0,63}$/u

export async function readJson(path) {
  try {
    return JSON.parse(await readFile(path, 'utf8'))
  } catch {
    throw new Error('Cannot read preview JSON.')
  }
}

export async function digest(path) {
  return createHash('sha256').update(await readFile(path)).digest('hex')
}

export async function readArtifact(path = new URL('./manifest.json', import.meta.url)) {
  const artifact = await readJson(path)
  if (artifact?.version !== versionLine) {
    throw new Error('Build the preview with the matching Registry Stack client package.')
  }
  return artifact
}

export const artifactDirectory = dirname(fileURLToPath(import.meta.url))

// The kind of each product a preview reaches, by service product ID: the
// BReg product and each routed product.
export function productKinds(plan) {
  const kinds = new Map((plan.routeProducts ?? []).map(product => [product.functionReference ?? product.id, product.kind]))
  kinds.set(plan.product.id, 'breg')
  return kinds
}

const plainObject = value => typeof value === 'object' && value !== null && !Array.isArray(value)

// The exact path-prefix grammar Registry Session checks before matching a
// module or page route.
const cleanPrefix = value => typeof value === 'string'
  && Buffer.byteLength(value) <= 256
  && value.startsWith('/')
  && /^[\x21-\x7e]+$/u.test(value)
  && !/[\\%?#]/u.test(value)
  && !value.includes('//')
  && value.split('/').every(segment => segment !== '.' && segment !== '..')

// A function's timeout when it declares none, the longest a page caller may
// wait, and the longest any call may run.
export const defaultFunctionTimeoutSeconds = 10
export const maxPageFunctionTimeoutSeconds = 60
export const maxFunctionTimeoutSeconds = 900

// The functions a page or a machine may call: those a page calls, then those
// only machines call.
const callableFunctions = preview => [...preview.functions, ...(preview.coordinatorFunctions ?? [])]

// The functions the preview serves: those a page or a machine may call, then
// those only a webhook calls, each once.
const servedFunctions = preview => [...new Set([...callableFunctions(preview), ...(preview.webhookFunctions ?? [])])]

export const defaultFunctionBodyBytes = 1024 * 1024
export const maxFunctionBodyBytes = 8 * defaultFunctionBodyBytes

// Validate the manifest items at build and run time. These are the only
// source of the function's limits on either path.
export function manifestFunctionLimits(preview, items) {
  const served = servedFunctions(preview)
  const integer = (value, min, max) => Number.isInteger(value) && value >= min && value <= max
  if (!Array.isArray(items) || items.length !== served.length || new Set(items.map(item => item?.id)).size !== served.length
    || items.some(item => !served.includes(item?.id)
      || !integer(item.timeoutSeconds, 1, preview.functions.includes(item.id) ? maxPageFunctionTimeoutSeconds : maxFunctionTimeoutSeconds)
      || !integer(item.bodyBytes, 1, maxFunctionBodyBytes)
      || !integer(item.concurrency?.perCaller, 1, 64)
      || !integer(item.concurrency?.total, item.concurrency.perCaller, 256))) {
    throw new Error('Expected one manifest item with valid timeout, body size and concurrency limits for each preview function.')
  }
  return Object.fromEntries(items.map(({ id, timeoutSeconds, bodyBytes, concurrency, stream }) => {
    const limits = { timeoutSeconds, bodyBytes, concurrency }
    if (stream !== undefined) {
      const maximum = preview.publicFunctions?.includes(id) ? maxPageFunctionTimeoutSeconds : maxFunctionTimeoutSeconds
      if (!plainObject(stream) || Object.keys(stream).length !== 3
        || !integer(stream.idleSeconds, 1, maxFunctionTimeoutSeconds)
        || !integer(stream.maximumSeconds, timeoutSeconds, maximum)
        || typeof stream.productCalls !== 'boolean') {
        throw new Error('Expected valid stream limits in the function manifest item.')
      }
      limits.stream = { ...stream }
    }
    return [id, limits]
  }))
}

// The served functions Coordinator may call, from the plan's
// `machineFunctions`: each function that declares a machine caller. A
// function no page calls is served for a machine caller, so it is always
// among them, unless only a webhook calls it. A plan that names none names
// an empty list.
export function machineFunctions(plan) {
  const served = callableFunctions(plan.preview)
  const declared = plan.machineFunctions ?? []
  if (!Array.isArray(declared) || new Set(declared).size !== declared.length
    || declared.some(name => !served.includes(name))
    || (plan.preview.coordinatorFunctions ?? []).some(name => !declared.includes(name))) {
    throw new Error('Expected the served functions Coordinator may call, each once and with every function a machine calls and no page calls.')
  }
  return [...declared]
}

// The preview actors each page function admits, by function name: the actors
// whose roles the function's page caller roles admit, as the plan's preview
// names them. A function the plan leaves out admits every actor.
export function functionActors(preview) {
  const declared = preview.functionActors
  if (declared === undefined) return new Map()
  const actors = preview.actors === undefined
    ? [preview.actor].filter(actor => actor !== undefined)
    : Object.keys(preview.actors ?? {})
  if (!plainObject(declared) || Object.entries(declared).some(([name, names]) => !preview.functions.includes(name)
    || !Array.isArray(names) || new Set(names).size !== names.length || names.some(actor => !actors.includes(actor)))) {
    throw new Error('Expected the preview actors each page function admits, by function name.')
  }
  return new Map(Object.entries(declared).map(([name, names]) => [name, new Set(names)]))
}

// The product IDs each served function declares in service.yaml, by function
// name, as the plan's `functionProducts` names them. It names every served
// function, and a function that reaches no product as the person names an
// empty list. The build writes the result into the bundle manifest, and the
// run reads it back through here, so this is the one place that reads the
// declaration.
export function functionProducts(plan) {
  const served = servedFunctions(plan.preview)
  const declared = plan.functionProducts ?? {}
  const kinds = productKinds(plan)
  if (typeof declared !== 'object' || declared === null || Array.isArray(declared)) {
    throw new Error('Expected the products each preview function declares, by function name.')
  }
  for (const [name, products] of Object.entries(declared)) {
    if (!served.includes(name)) throw new Error('The plan declares products for a function the preview does not serve.')
    if (!Array.isArray(products) || new Set(products).size !== products.length || products.some(id => !kinds.has(id))) {
      throw new Error('A preview function declares a product the service does not run, or one twice.')
    }
  }
  if (served.some(name => !Object.hasOwn(declared, name))) {
    throw new Error('The plan names no products for a function the preview serves.')
  }
  return Object.fromEntries(served.map(name => [name, [...declared[name]]]))
}

export function functionServiceProducts(plan) {
  const kinds = productKinds(plan)
  const served = new Set(servedFunctions(plan.preview))
  const entries = Object.entries(plan.functionServiceProducts ?? {})
  for (const [name, entry] of entries) {
    if (!served.has(name) || !plainObject(entry) || typeof entry.role !== 'string' || !localId.test(entry.role)
      || !Array.isArray(entry.products) || !entry.products.length || new Set(entry.products).size !== entry.products.length
      || entry.products.some(id => !kinds.has(id))) {
      throw new Error('A preview function needs a service role and declared service products.')
    }
  }
  return Object.fromEntries(entries)
}

function serviceProductBindings(artifact, functions) {
  const bindings = new Map()
  for (const [name, { role, products }] of Object.entries(functionServiceProducts(artifact))) {
    if (!functions.has(name)) continue
    for (const reference of products) {
      if (!bindings.has(reference)) bindings.set(reference, new Set())
      bindings.get(reference).add(role)
    }
  }
  return bindings
}

export function loopbackOrigin(value) {
  const url = typeof value === 'string' ? URL.parse(value) : null
  if (url?.protocol !== 'http:' || url.hostname !== '127.0.0.1' || !url.port || url.origin !== value) {
    throw new Error('Expected an IPv4 loopback HTTP origin with an explicit port.')
  }
  return value
}

export async function prepareRuntimeConfig({ artifact, deployment, run }) {
  if (
    await digest(deployment) !== artifact.declarationDigest ||
    run.preview?.declarationDigest !== artifact.declarationDigest
  ) {
    throw new Error('The service declaration changed after the preview build. Start again.')
  }
  if (run.schema !== schema || run.insecureLocal !== true || typeof run.runId !== 'string' || !run.runId) {
    throw new Error('Expected the Registry Stack local service preview run input.')
  }
  const { port, origin } = run
  if (loopbackOrigin(origin) !== `http://127.0.0.1:${port}` || !Number.isInteger(port)) {
    throw new Error('The preview address differs from the reserved run address.')
  }
  if (loopbackOrigin(run.breg?.baseUrl) === origin || run.breg?.audience !== artifact.product.audience
    || run.preview.productId !== artifact.product.id || run.preview.profile !== artifact.product.profile) {
    throw new Error('The preview product or audience differs from the checked plan.')
  }
  const { authorizationFile, functionHost, actors, session } = run.preview
  // Only Session's check verifies a webhook delivery.
  if (session === undefined && (artifact.preview.webhookFunctions ?? []).length > 0) {
    throw new Error('A preview that serves webhook functions needs Registry Session.')
  }
  if (session !== undefined) {
    checkSession(artifact, run)
  } else if (artifact.preview?.actors === undefined) {
    if (actors !== undefined) throw new Error('A single-actor preview takes no actors.')
    if (typeof authorizationFile !== 'string' || !isAbsolute(authorizationFile)) {
      throw new Error('The preview needs an owner-only run authorization file.')
    }
  } else {
    checkActors(artifact, run, actors)
  }
  if (servedFunctions(artifact.preview).length > 0) {
    if (run.preview.bundleDigest !== undefined && !/^[0-9a-f]{64}$/u.test(run.preview.bundleDigest)) {
      throw new Error('Expected the preview bundle digest.')
    }
    const functionPort = functionHost?.port
    if (!Number.isInteger(functionPort) || functionPort < 1 || functionPort > 65535 || functionPort === port
      || `http://127.0.0.1:${functionPort}` === run.breg.baseUrl
      || typeof functionHost.keyFile !== 'string' || !isAbsolute(functionHost.keyFile)) {
      throw new Error('The preview needs the reserved function host port and owner-only host key file.')
    }
    const ids = (artifact.routeProducts ?? []).filter(product => product.kind === 'coordinator').map(product => product.id)
    if ((ids.length > 1 && run.preview.machine === undefined) || functionHost.coordinatorKeyFiles !== undefined) {
      const keys = functionHost.coordinatorKeyFiles
      const files = keys !== null && typeof keys === 'object' && !Array.isArray(keys) ? Object.entries(keys) : []
      if (ids.length < 2 || files.length !== ids.length || files.some(([id, file]) =>
        !ids.includes(id) || typeof file !== 'string' || !isAbsolute(file) || file === functionHost.keyFile)
        || new Set(files.map(([, file]) => file)).size !== ids.length) {
        throw new Error('The preview needs one distinct host key file per Coordinator project.')
      }
    }
  } else if (functionHost !== undefined) {
    throw new Error('A preview without functions takes no function host.')
  }
  if (run.preview.reviewDoor !== undefined) checkReviewDoor(artifact, run)
  checkFunctionSecrets(artifact, run.preview.functionSecrets)
  checkFunctionConnections(artifact, run.preview.functionConnections)
  checkPeople(artifact, run.preview.people)
  return { schema, runId: run.runId, origin, port, breg: run.breg, preview: run.preview }
}

function checkSession(artifact, run) {
  const { session, authorizationFile, actors, reviewDoor, people, functionHost } = run.preview
  const entries = plainObject(session) ? Object.entries(session) : []
  const keys = entries.map(([name]) => name)
  const allowedKeys = [
    'publicOrigin', 'checkOrigin', 'passCheckOrigin', 'webhookCheckOrigin', 'reviewCheckOrigin',
    'actorProfiles', 'products', 'serviceProducts', 'reviewRelay', 'functionDoor',
    'moduleRoutes', 'pages', 'callerActors', 'browserOrigin', 'issuerUpstream',
  ]
  const aliases = artifact.preview.actors === undefined
    ? [artifact.preview.actor].filter(alias => typeof alias === 'string')
    : Object.keys(artifact.preview.actors)
  const profiles = plainObject(session?.actorProfiles) ? Object.entries(session.actorProfiles) : []
  const products = plainObject(session?.products) ? Object.entries(session.products) : []
  const inventory = new Map((artifact.routeProducts ?? []).map(product => [product.id, product.kind]))
  inventory.set(artifact.product.id, 'breg')
  const sessionOrigin = value => {
    try {
      return loopbackOrigin(value)
    } catch {
      return undefined
    }
  }
  const browser = typeof session?.browserOrigin === 'string' ? URL.parse(session.browserOrigin) : null
  if (session?.browserOrigin !== undefined || session?.issuerUpstream !== undefined) {
    if (browser?.protocol !== 'https:' || browser.origin !== session.browserOrigin
      || sessionOrigin(session.issuerUpstream) === undefined || session.moduleRoutes !== undefined) {
      throw new Error('An HTTPS preview needs a canonical browser origin and its run-local issuer.')
    }
  }
  const origins = ['publicOrigin', 'checkOrigin', 'passCheckOrigin', 'webhookCheckOrigin', 'reviewCheckOrigin', 'issuerUpstream']
    .filter(name => session?.[name] !== undefined).map(name => sessionOrigin(session[name]))
  const needsPass = artifact.preview.functions.length > 0
  // A served webhook function is checked on its own listener and uses its pass.
  const needsWebhook = (artifact.preview.webhookFunctions ?? []).length > 0
  const missingListener = needsPass && session?.passCheckOrigin === undefined ? 'pass check listener for page functions'
    : needsWebhook && session?.passCheckOrigin === undefined ? 'pass check listener for webhook functions'
      : needsWebhook && session?.webhookCheckOrigin === undefined ? 'webhook check listener for webhook functions'
        : undefined
  const review = session?.reviewRelay
  const functionDoor = session?.functionDoor
  const reviewOrigin = plainObject(review) && Number.isInteger(review.port)
    ? `http://127.0.0.1:${review.port}` : undefined
  const functionDoorOrigin = plainObject(functionDoor) && Number.isInteger(functionDoor.port)
    ? `http://127.0.0.1:${functionDoor.port}` : undefined
  const reserved = new Set([
    run.origin, run.breg.baseUrl, functionHost && `http://127.0.0.1:${functionHost.port}`,
    reviewOrigin, functionDoorOrigin,
  ].filter(Boolean))
  const reviewConfigured = session?.reviewCheckOrigin !== undefined || review !== undefined
  const validReview = !reviewConfigured || (typeof session.reviewCheckOrigin === 'string'
    && plainObject(review) && Object.keys(review).length === 1
    && Number.isInteger(review.port) && review.port >= 1 && review.port <= 65535
    && reviewOrigin !== run.origin && reviewOrigin !== run.breg.baseUrl
    && !origins.includes(reviewOrigin)
    && (artifact.routeProducts ?? []).some(product => product.kind === 'casework'))
  const validFunctionDoor = functionDoor === undefined
    ? !(reviewConfigured && needsPass)
    : reviewConfigured && needsPass && plainObject(functionDoor) && Object.keys(functionDoor).length === 1
      && Number.isInteger(functionDoor.port) && functionDoor.port >= 1 && functionDoor.port <= 65535
      && functionDoorOrigin !== run.origin && functionDoorOrigin !== run.breg.baseUrl
      && functionDoorOrigin !== reviewOrigin && !origins.includes(functionDoorOrigin)
  const validProducts = products.length > 0 && products.every(([id, product]) => {
    const productProfiles = plainObject(product?.actorProfiles) ? Object.entries(product.actorProfiles) : []
    const origin = sessionOrigin(product?.origin)
    return inventory.has(id) && origin !== undefined && origin !== run.origin && !origins.includes(origin)
      && productProfiles.length === aliases.length && productProfiles.every(([alias, profile]) => aliases.includes(alias)
        && (profile === null || (typeof profile === 'string' && localId.test(profile))))
  })
  const primary = plainObject(session?.products?.[artifact.product.id]) ? session.products[artifact.product.id] : undefined
  const validPage = page => plainObject(page) && Object.keys(page).length === 4
    && cleanPrefix(page.prefix)
    && (page.match === 'prefix' || (page.match === 'exact' && page.prefix === '/'))
    && typeof page.public === 'boolean'
    && (page.public ? page.signIn === null : typeof page.signIn === 'string' && localId.test(page.signIn))
  const validRoutes = session?.moduleRoutes === undefined && session?.pages === undefined && session?.callerActors === undefined
    || Array.isArray(session?.moduleRoutes) && Array.isArray(session?.pages)
      && session.moduleRoutes.every(route => plainObject(route) && Object.hasOwn(session.products ?? {}, route.product)
        && cleanPrefix(route.prefix) && (route.rewrite === null || cleanPrefix(route.rewrite))
        && (route.signIns === null
          || (Array.isArray(route.signIns) && route.signIns.every(kind => typeof kind === 'string' && localId.test(kind)))))
      && session.pages.every(validPage)
      && Array.isArray(session?.callerActors) && session.callerActors.every(entry => Array.isArray(entry) && entry.length === 4
        && entry.slice(0, 3).every(field => typeof field === 'string' && field.length > 0)
        && aliases.includes(entry[3]))
  if (!plainObject(session) || keys.some(name => !allowedKeys.includes(name))
    || typeof session.publicOrigin !== 'string' || typeof session.checkOrigin !== 'string'
    || (session.passCheckOrigin !== undefined && typeof session.passCheckOrigin !== 'string')
    || (session.reviewCheckOrigin !== undefined && typeof session.reviewCheckOrigin !== 'string')
    || missingListener !== undefined || (!needsWebhook && session.webhookCheckOrigin !== undefined)
    || origins.includes(undefined) || new Set(origins).size !== origins.length || origins.some(origin => reserved.has(origin))
    || !validReview || !validFunctionDoor
    || aliases.length < 1 || profiles.length !== aliases.length || profiles.some(([alias]) => !aliases.includes(alias))
    || profiles.some(([, profile]) => profile !== null && (typeof profile !== 'string' || !localId.test(profile)))
    || !validProducts || !validRoutes || primary?.origin !== run.breg.baseUrl || !isDeepStrictEqual(primary?.actorProfiles, session.actorProfiles)
    || aliases.some(alias => Object.keys(artifact.preview.actors?.[alias] ?? { breg: artifact.preview.breg }).some(kind =>
      !products.some(([id, product]) => inventory.get(id) === kind && Object.hasOwn(product.actorProfiles, alias))))
    || authorizationFile !== undefined || actors !== undefined || reviewDoor !== undefined || people !== undefined) {
    throw new Error(missingListener !== undefined
      ? 'The Session preview needs its ' + missingListener + '.'
      : 'The Session preview needs distinct checked listeners and one product mapping for each authored actor.')
  }
  // Session's pass carries the service identity of page and webhook functions.
  const bindings = serviceProductBindings(artifact,
    new Set([...artifact.preview.functions, ...(artifact.preview.webhookFunctions ?? [])]))
  const routed = new Map((artifact.routeProducts ?? []).map(product => [product.functionReference ?? product.id, product.id]))
  routed.set(artifact.product.id, artifact.product.id)
  const destinations = new Map(products.map(([id, product]) => [id, product.origin]))
  const serviceProducts = session.serviceProducts === undefined ? {} : session.serviceProducts
  const invalidBinding = () => new Error('The Session preview needs checked service product bindings for each page and webhook function role and product.')
  if (!plainObject(serviceProducts) || Object.keys(serviceProducts).length !== bindings.size
    || (bindings.size > 0 && !localId.test(artifact.serviceId ?? ''))) throw invalidBinding()
  for (const [reference, product] of Object.entries(serviceProducts)) {
    const roles = bindings.get(reference)
    const id = routed.get(reference)
    const origin = sessionOrigin(product?.origin)
    if (roles === undefined || !plainObject(product) || Object.keys(product).length !== 3
      || product.runtimeId !== id || !localId.test(id ?? '') || origin === undefined
      || (reserved.has(origin) && origin !== run.breg.baseUrl) || origins.includes(origin)
      || (destinations.has(id) && destinations.get(id) !== origin)
      || !plainObject(product.clientProfiles) || Object.keys(product.clientProfiles).length !== roles.size) {
      throw invalidBinding()
    }
    const selectsProfile = ['breg', 'casework', 'scheduling'].includes(inventory.get(id))
    for (const role of roles) {
      const client = artifact.serviceId + '-functions-' + role
      const profile = product.clientProfiles[client]
      if (!Object.hasOwn(product.clientProfiles, client) || !localId.test(client)
        || (selectsProfile ? typeof profile !== 'string' || !localId.test(profile) : profile !== null)) throw invalidBinding()
    }
    destinations.set(id, origin)
  }
}

function checkFunctionConnections(artifact, connections = {}) {
  if (!plainObject(connections)) throw new Error('Expected the preview function connections by name.')
  const used = new Map()
  const inventory = validateManifestConnections(artifact.connections)
  for (const item of artifact.functions ?? []) {
    const declared = item.connections === undefined ? [] : item.connections
    if (!Array.isArray(declared) || new Set(declared.map(entry => entry?.name)).size !== declared.length) {
      throw new Error('Expected each manifest connection once for function ' + item.id + '.')
    }
    for (const entry of declared) {
      const { name, kind } = entry ?? {}
      if (typeof name !== 'string' || !Object.hasOwn(inventory, name) || inventory[name].kind !== kind) {
        throw new Error('Invalid manifest connection for function ' + item.id + '.')
      }
      used.set(name, kind)
    }
  }
  for (const [name, kind] of used) {
    const connection = Object.hasOwn(connections, name) ? connections[name] : undefined
    if (!plainObject(connection) || connection.kind !== kind) {
      throw new Error('The preview needs a ' + kind + ' mapping for connection ' + name + '.')
    }
    const valid = kind === 'postgres'
      ? Object.keys(connection).length === 5
        && typeof connection.database === 'string' && /^[A-Za-z0-9_]{1,63}$/u.test(connection.database)
        && Number.isInteger(connection.port) && connection.port >= 1 && connection.port <= 65535
        && typeof connection.caFile === 'string' && isAbsolute(connection.caFile)
        && typeof connection.credentialFile === 'string' && isAbsolute(connection.credentialFile)
        && basename(connection.credentialFile) === 'connection-' + name
      : Object.keys(connection).length === 3 && typeof connection.host === 'string' && connection.host.length <= 253
        && (isIP(connection.host) !== 0 || connection.host.replace(/\.$/u, '').split('.')
          .every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/iu.test(label)))
        && Number.isInteger(connection.port) && connection.port >= 1 && connection.port <= 65535
    if (!valid) throw new Error('Invalid preview mapping for connection ' + name + '.')
  }
  if (Object.keys(connections).length !== used.size) {
    throw new Error('The preview received a connection no served function declares.')
  }
}

export async function readFunctionConnections(preview, item) {
  const entries = await Promise.all((item.connections ?? []).map(async ({ name, kind }) => {
    const connection = preview.functionConnections[name]
    if (kind === 'tcp') {
      return [name, Object.freeze({ kind, host: connection.host, port: connection.port })]
    }
    const invalid = () => new Error('Cannot read the local PostgreSQL credential for preview connection ' + name + '.')
    let credential
    try {
      credential = await readJson(connection.credentialFile)
    } catch {
      throw invalid()
    }
    if (!plainObject(credential) || Object.keys(credential).length !== 2
      || ![credential.user, credential.password].every(value => typeof value === 'string' && value && value.isWellFormed())) {
      throw invalid()
    }
    const { user, password } = credential
    const { port, database, caFile } = connection
    const invalidCa = () => new Error('Cannot read the local PostgreSQL CA bundle for preview connection ' + name + '.')
    let ca
    try {
      ca = new TextDecoder('utf-8', { fatal: true }).decode(await readFile(caFile))
    } catch {
      throw invalidCa()
    }
    if (!ca.trim()) {
      throw invalidCa()
    }
    const host = new SocketAddress().address
    const tls = Object.freeze({ serverName: host, ca })
    return [name, Object.freeze({ kind, host, port, database, user, password, tls })]
  }))
  return Object.freeze(Object.fromEntries(entries))
}

function checkReviewDoor(artifact, run) {
  const { reviewDoor, actors, functionHost } = run.preview
  const casework = (artifact.routeProducts ?? []).find(product => product.kind === 'casework')
  const origin = 'http://127.0.0.1:' + reviewDoor?.port
  const products = actors?.flatMap(actor => Object.values(actor.products)) ?? []
  if (!casework || !Number.isInteger(reviewDoor?.port) || reviewDoor.port < 1 || reviewDoor.port > 65535
    || reviewDoor.port === run.port || reviewDoor.port === functionHost?.port || origin === run.breg.baseUrl
    || actors?.some(actor => actor.port === reviewDoor.port) || products.some(product => product.baseUrl === origin)
    || typeof reviewDoor.profile !== 'string' || !localId.test(reviewDoor.profile) || !plainObject(reviewDoor.actors)
    || !Object.values(reviewDoor.actors).includes(true)
    || Object.entries(reviewDoor.actors).some(([name, hasSource]) => {
      const actor = actors?.find(candidate => candidate.name === name)
      const prefix = 'application-preview-actor-authorization-' + name.length + '-' + name + '-'
      const actorFile = product => product !== undefined && basename(product.authorizationFile).startsWith(prefix)
      const breg = actor?.products[artifact.product.id]
      // The runner checks the source profile against the paired Action. The
      // actor's BReg product profile belongs to its ordinary page routes.
      return !actorFile(actor?.products[casework.id]) || typeof hasSource !== 'boolean'
        || (hasSource && !actorFile(breg))
    })) {
    throw new Error('The preview review door needs its own loopback address and checked actor credentials.')
  }
}

// The person behind each actor, as the run names them: a subject and the
// issuer. The run knows these from its own sign-in setup, so a function's
// context names that person and never reads one from a credential.
function checkPeople(artifact, people) {
  if (people === undefined) return
  const actors = artifact.preview.actors === undefined
    ? [artifact.preview.actor].filter(actor => actor !== undefined)
    : Object.keys(artifact.preview.actors)
  const text = value => typeof value === 'string' && value !== ''
  if (!plainObject(people) || Object.entries(people).some(([actor, person]) => !actors.includes(actor)
    || !plainObject(person) || Object.keys(person).some(key => key !== 'subject' && key !== 'issuer')
    || !text(person.subject) || !text(person.issuer))) {
    throw new Error('Expected preview people as a subject and an issuer for actors the plan names.')
  }
}

// The person behind one actor's gateway: the run's subject and issuer for
// that actor, with the actor as the sign-in kind. Null when the run names no
// person for the actor.
export function functionPerson(preview, actor) {
  if (actor === null || !Object.hasOwn(preview.people ?? {}, actor)) return null
  const { subject, issuer } = preview.people[actor]
  return { subject, issuer, signInKind: actor }
}

// Each function's own secrets, as secret names and the absolute files that
// hold their values, for functions the preview serves.
function checkFunctionSecrets(artifact, secrets) {
  if (secrets === undefined) secrets = {}
  const served = servedFunctions(artifact.preview)
  if (typeof secrets !== 'object' || secrets === null || Array.isArray(secrets)) {
    throw new Error('Expected preview function secrets by function name.')
  }
  for (const [name, files] of Object.entries(secrets)) {
    if (!served.includes(name)) throw new Error('The run names secrets for a function the preview does not serve.')
    if (typeof files !== 'object' || files === null || Array.isArray(files)
      || Object.entries(files).some(([key, file]) => !localId.test(key) || typeof file !== 'string' || !isAbsolute(file))) {
      throw new Error('Expected preview function secrets as secret names and absolute files.')
    }
  }
  for (const { id, secrets: names } of artifact.functions ?? []) {
    const files = Object.hasOwn(secrets, id) ? secrets[id] : {}
    for (const name of names) {
      if (!Object.hasOwn(files, name)) throw new Error('Function ' + id + ' declares secret ' + name + ', which has no development value.')
    }
    for (const name of Object.keys(files)) {
      if (!names.includes(name)) throw new Error('Function ' + id + ' does not declare secret ' + name + '.')
    }
  }
}

function secretFiles(preview) {
  return Object.values(preview.functionSecrets ?? {}).flatMap(files => Object.values(files))
}

// One function's secrets, read from the files the run names. A file's value
// is its text without one final line ending.
export async function readFunctionSecrets(preview, name) {
  const files = Object.hasOwn(preview.functionSecrets ?? {}, name) ? preview.functionSecrets[name] : {}
  const secrets = {}
  for (const [key, file] of Object.entries(files)) {
    secrets[key] = (await readFile(file, 'utf8')).replace(/\r?\n$/u, '')
  }
  return Object.freeze(secrets)
}

// Each actor has its own loopback origin, and for each product it may reach
// the product's origin and audience as checked, the access profile the
// gateway pins when the product selects one by query, and its own credential file.
function checkActors(artifact, run, actors) {
  const names = Object.keys(artifact.preview.actors)
  const products = new Map((artifact.routeProducts ?? []).map(product => [product.id, product]))
  products.set(artifact.product.id, { id: artifact.product.id, kind: 'breg', audience: artifact.product.audience })
  if (run.preview.authorizationFile !== undefined) {
    throw new Error('An actors preview takes no single authorization file.')
  }
  if (!Array.isArray(actors) || actors.map(actor => actor?.name).join() !== names.join()) {
    throw new Error('The preview actors differ from the checked plan.')
  }
  const ports = new Set([run.preview.functionHost?.port, URL.parse(run.breg.baseUrl)?.port])
  actors.forEach((actor, index) => {
    if (index === 0 && (actor.origin !== run.origin || actor.port !== run.port)) {
      throw new Error('The first preview actor must serve the run origin.')
    }
    if (loopbackOrigin(actor.origin) !== `http://127.0.0.1:${actor.port}` || !Number.isInteger(actor.port)
      || ports.has(actor.port) || ports.has(String(actor.port))) {
      throw new Error('Each preview actor needs its own reserved loopback address.')
    }
    ports.add(actor.port)
    const routes = artifact.preview.actors[actor.name]
    const entries = typeof actor.products === 'object' && actor.products !== null ? Object.entries(actor.products) : []
    const kinds = entries.map(([id]) => products.get(id)?.kind)
    if (Object.keys(routes).some(kind => !kinds.includes(kind))) {
      throw new Error('A preview actor reaches a product it has no credential for.')
    }
    for (const [id, product] of entries) {
      const checked = Object.hasOwn(Object.fromEntries(products), id) ? products.get(id) : undefined
      if (!checked) throw new Error('A preview actor has a credential for a product the plan does not route.')
      if (loopbackOrigin(product.baseUrl) === actor.origin) {
        throw new Error("A preview actor reaches a product on the actor's own origin.")
      }
      if (product.audience !== checked.audience
        || (['breg', 'casework', 'scheduling'].includes(checked.kind) ? typeof product.profile !== 'string' : product.profile !== null)
        || typeof product.authorizationFile !== 'string' || !isAbsolute(product.authorizationFile)) {
        throw new Error('A preview actor product differs from the checked plan.')
      }
    }
  })
}

async function checkCredentialPath(path, runFile) {
  const file = await lstat(path)
  if (dirname(path) !== dirname(runFile) || !file.isFile() || file.isSymbolicLink()
    || file.uid !== process.getuid() || (file.mode & 0o077) !== 0 || file.size > 8192) {
    throw new Error('The preview needs an owner-only run authorization file.')
  }
}

// A function secret is an owner-only regular file in the run directory, as a
// credential is, and holds up to 64 KiB.
async function checkSecretPath(path, directory, label = 'function secret files') {
  const file = await lstat(path).catch(() => undefined)
  if (file === undefined || dirname(path) !== directory || !file.isFile() || file.isSymbolicLink()
    || file.uid !== process.getuid() || (file.mode & 0o077) !== 0 || file.size > 64 * 1024) {
    throw new Error('The preview needs owner-only ' + label + ' in the run directory.')
  }
}

export async function configure({ artifact, deployment, runFile }) {
  const config = await prepareRuntimeConfig({ artifact, deployment, run: await readJson(runFile) })
  if (config.preview.session !== undefined) {
    // Session owns browser credentials in memory. There are no actor bearer files.
  } else if (config.preview.actors === undefined) {
    await checkCredentialPath(config.preview.authorizationFile, runFile)
  } else {
    for (const actor of config.preview.actors) {
      for (const product of Object.values(actor.products)) await checkCredentialPath(product.authorizationFile, runFile)
    }
  }
  const localFunctions = config.preview.session === undefined ? callableFunctions(artifact.preview) : machineFunctions(artifact)
  const expected = serviceProductBindings(artifact, new Set(localFunctions))
  const credentials = config.preview.functionServiceCredentials ?? {}
  const actual = Object.entries(credentials).flatMap(([role, products]) => Object.keys(products).map(id => [role, id]))
  if ([...expected.values()].reduce((count, roles) => count + roles.size, 0) !== actual.length
    || actual.some(([role, id]) => !expected.get(id)?.has(role))) {
    throw new Error('The preview needs a credential for each declared service role and product.')
  }
  for (const [role, id] of actual) {
    const product = credentials[role][id]
    loopbackOrigin(product.origin)
    if (product.profile !== null && !localId.test(product.profile)) {
      throw new Error('Expected a product profile for a function service identity.')
    }
    await checkCredentialPath(product.authorizationFile, runFile)
  }
  if (config.preview.functionHost) {
    await checkCredentialPath(config.preview.functionHost.keyFile, runFile)
    for (const file of Object.values(config.preview.functionHost.coordinatorKeyFiles ?? {})) {
      await checkCredentialPath(file, runFile)
    }
  }
  for (const file of secretFiles(config.preview)) await checkSecretPath(file, dirname(runFile))
  for (const connection of Object.values(config.preview.functionConnections ?? {})) {
    if (connection.kind === 'postgres') await checkSecretPath(connection.credentialFile, dirname(runFile), 'connection credential files')
  }
  return config
}

export async function checkRuntimeConfig(configFile, artifact) {
  if (!configFile || !isAbsolute(configFile)) throw new Error('Expected the prepared preview configuration path.')
  const config = await readJson(configFile)
  const generation = basePreviewGeneration(configFile)
  const checked = await configure({
    artifact,
    deployment: join(artifactDirectory, 'service.yaml'),
    runFile: join(dirname(configFile), generation === 1 ? 'application-run.json' : `application-run-${generation}.json`),
  })
  if (!isDeepStrictEqual(config, checked)) {
    throw new Error('The prepared preview configuration differs from the active run.')
  }
  return checked
}

export function basePreviewGeneration(configFile) {
  const suffix = /\/application-host-([1-9][0-9]*)\.json$/u.exec(configFile)?.[1]
  const generation = suffix === undefined ? 1 : Number(suffix)
  if (!Number.isSafeInteger(generation)) throw new Error('Invalid prepared preview generation.')
  return generation
}

// All secrets in a generation are newly staged. There is no fallback to a
// previous generation's value when a declaration names a missing secret.
export async function generationSecrets(artifact, directory) {
  const values = Object.fromEntries(artifact.functions.map(({ id, secrets = [] }) => [id, Object.fromEntries(
    secrets.map(name => {
      if (!localId.test(name)) throw new Error('Invalid preview function secret name.')
      return [name, join(directory, 'secret-' + name)]
    }),
  )]))
  checkFunctionSecrets(artifact, values)
  for (const file of new Set(secretFiles({ functionSecrets: values }))) await checkSecretPath(file, directory)
  return values
}

export async function readHostKey(path) {
  const key = /^([A-Za-z0-9_-]{32,256})\n?$/u.exec(await readFile(path, 'utf8'))?.[1]
  if (!key) throw new Error('Expected the run function host key file.')
  return key
}

export async function readAuthorization(path) {
  const line = await readFile(path, 'utf8')
  const authorization = /^Authorization: (Bearer [A-Za-z0-9._-]+)\r?\n?$/u.exec(line)?.[1]
  if (!authorization) throw new Error('Expected a Registry Stack run authorization header file.')
  return authorization
}

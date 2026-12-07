import { realpath, rename, writeFile } from 'node:fs/promises'
import { dirname, join, sep } from 'node:path'
import { isDeepStrictEqual } from 'node:util'
import { createCallPasses, startCallListener } from './call-pass.mjs'
import {
  artifactDirectory, checkRuntimeConfig, configEnvironment, functionPerson, functionProducts, functionServiceProducts, generationSecrets, localId, manifestFunctionLimits,
  machineFunctions, readArtifact, readAuthorization, readFunctionConnections, readFunctionSecrets, readHostKey,
} from './config.mjs'
import {
  actorGatewayOptions, collectStaticFiles, createSessionPassForwarder, previewPolicy, sessionProductAliases, startPreviewGateway,
} from './gateway.mjs'
import { createFunctionGenerations, functionGenerationDirectory } from './function-generation.mjs'
import { functionHostAuthorizer, startFunctionHost } from './host.mjs'
import { functionDiagnosticScrubber, singleLogLine } from './log.mjs'
import { liveReviewSource, reviewAuthorization, startReviewDoor } from './review-door.mjs'
import { createSessionGateway } from './session-gateway.mjs'

const sandboxRequirement = {
  'requires-linux': 'Use a Linux host with Bubblewrap.',
  'bubblewrap-missing': 'Install Bubblewrap on this host.',
  'bubblewrap-unavailable': 'Check that Bubblewrap can start with the required Linux namespaces and Node runtime.',
}

// One line of a function's log, as rstack dev shows it. A line never shows a
// call's credential.
function functionLogLine({ level, function: name, callId, message }, scrub) {
  return singleLogLine(scrub('Function ' + name + ' call ' + (callId ?? 'without an ID') + ' [' + level + ']: ' + message))
}

// The supervisor checks declaration-level identities before publishing. The
// runner also checks the effective wiring it uses to authorize and mint passes.
function checkGenerationWiring(original, previous, candidate, policy, products, service, machine) {
  function unchanged(name, field, before, after) {
    if (!isDeepStrictEqual(before, after)) throw new Error('restart needed: ' + name + ' ' + field + ' changed')
  }
  const serviceFor = (entries, name) => Object.hasOwn(entries, name) ? entries[name] : undefined
  const staticPreview = ({ functions, coordinatorFunctions, functionActors, ...rest }) => rest
  for (const field of ['serviceId', 'product', 'routeProducts', 'connections', 'staticOutput']) {
    unchanged('service', field, original[field], candidate[field])
  }
  unchanged('service', 'preview', staticPreview(original.preview), staticPreview(candidate.preview))
  if (!/^[0-9a-f]{64}$/u.test(candidate.declarationDigest ?? '')) throw new Error('Invalid function declaration digest.')
  const basePolicy = previewPolicy(original.preview)
  const baseProducts = functionProducts(original)
  const baseService = functionServiceProducts(original)
  const baseMachine = new Set(machineFunctions(original))
  const connected = new Set(original.functions.flatMap(item => (item.connections ?? []).map(({ name }) => name)))
  const allProducts = new Set([...Object.values(baseProducts).flat(), ...Object.values(baseService).flatMap(entry => entry.products)])
  for (const item of candidate.functions) {
    const name = item.id
    const base = original.functions.find(item => item.id === name)
    const prior = previous.manifest.functions.find(item => item.id === name)
    const role = serviceFor(service, name)
    if (base || prior) {
      const current = base ? basePolicy : previous.policy
      unchanged(name, 'callers', [current.functions.has(name), current.functionActors.get(name),
        (base ? baseMachine : previous.machineFunctions).has(name)],
      [policy.functions.has(name), policy.functionActors.get(name), machine.has(name)])
      unchanged(name, 'products', (base ? baseProducts : previous.functionProducts)[name], products[name])
      unchanged(name, 'role', serviceFor(base ? baseService : previous.functionServiceProducts, name), role)
      unchanged(name, 'connections', (base ?? prior).connections ?? [], item.connections ?? [])
    } else {
      if (machine.has(name)) throw new Error('restart needed: ' + name + ' callers changed')
      if (products[name].some(id => !allProducts.has(id))) throw new Error('restart needed: ' + name + ' products changed')
      if (role && !Object.values(baseService).some(entry => entry.role === role.role
        && role.products.every(id => entry.products.includes(id)))) {
        throw new Error('restart needed: ' + name + ' role changed')
      }
      if ((item.connections ?? []).some(connection => !connected.has(connection.name)
        || connection.kind !== original.connections?.[connection.name]?.kind)) {
        throw new Error('restart needed: ' + name + ' connections changed')
      }
    }
  }
}

async function run() {
  const configFile = process.env[configEnvironment]
  const artifact = await readArtifact()
  const config = await checkRuntimeConfig(configFile, artifact)
  const actors = config.preview.actors
  const sessionConfig = config.preview.session
  const session = sessionConfig === undefined ? undefined : createSessionGateway(sessionConfig)
  const productKinds = new Map((artifact.routeProducts ?? []).map(product => [product.id, product.kind]))
  productKinds.set(artifact.product.id, 'breg')
  const sessionProducts = sessionConfig === undefined ? undefined : Object.fromEntries(Object.entries(sessionConfig.products)
    .map(([id, product]) => [id, { origin: product.origin, kind: productKinds.get(id) }]))
  const serviceTargets = Object.fromEntries(Object.entries(sessionConfig?.serviceProducts ?? {})
    .map(([reference, product]) => [reference, { origin: product.origin, kind: productKinds.get(product.runtimeId) }]))
  const sessionAliases = sessionProductAliases(artifact.routeProducts, sessionProducts)
  const reviewDoor = config.preview.reviewDoor
  const casework = artifact.routeProducts?.find(product => product.kind === 'casework')
  const { coordinatorFunctions } = previewPolicy(artifact.preview)
  for (const file of session !== undefined ? [] : actors === undefined
    ? [config.preview.authorizationFile]
    : actors.flatMap(actor => Object.entries(actor.products)
      .filter(([id]) => id !== casework?.id || !Object.hasOwn(reviewDoor?.actors ?? {}, actor.name))
      .map(([, product]) => product.authorizationFile))) {
    await readAuthorization(file)
  }
  const listeners = []
  const closeListeners = () => Promise.all(listeners.map(listener => listener.close()))
  try {
    const shared = {
      devUiUrl: config.preview.devUiUrl === undefined ? undefined : new URL(config.preview.devUiUrl),
      preview: artifact.preview,
      session,
    }
    const reviewCredentials = new Map()
    if (reviewDoor) {
      if (process.env.RSTACK_PREVIEW_REVIEW_FD !== '0') {
        throw new Error('The preview run did not supply a bound review listener.')
      }
      const reviewActors = actors.filter(actor => Object.hasOwn(reviewDoor.actors, actor.name)).map(actor => {
        const credential = reviewAuthorization(() => readAuthorization(actor.products[casework.id].authorizationFile))
        reviewCredentials.set(actor.name, credential)
        return {
          name: actor.name,
          casework: credential.has,
          breg: reviewDoor.actors[actor.name] ? () => liveReviewSource(
            () => readAuthorization(actor.products[artifact.product.id].authorizationFile)) : undefined,
        }
      })
      listeners.push(await startReviewDoor({
        port: reviewDoor.port,
        fd: 0,
        source: config.breg.baseUrl,
        profile: reviewDoor.profile,
        actors: reviewActors,
      }))
    }
    const host = config.preview.functionHost
    const passes = host && createCallPasses()
    // Functions reach their declared products through the run's private listener.
    const foreign = session && createSessionPassForwarder({
      session, products: sessionProducts, aliases: sessionAliases, serviceProducts: serviceTargets,
    })
    const internal = host && await startCallListener({ passes, foreign })
    if (internal) listeners.push(internal)
    const pointer = join(dirname(configFile), 'functions-generation.json')
    const generations = createFunctionGenerations({
      childEntry: join(artifactDirectory, 'function-child.mjs'),
      pointer,
      async onSandbox(availability) {
        await writeFile(join(dirname(configFile), 'function-sandbox.json'),
          JSON.stringify({ availability }) + '\n', { flag: 'wx', mode: 0o600 })
        if (process.env.RSTACK_PREVIEW_REQUIRE_SANDBOX === '1' && availability !== 'bubblewrap') {
          throw new Error('Strict preview functions require Linux with working Bubblewrap. ' + sandboxRequirement[availability])
        }
      },
      async onResult(receipt) {
        const file = join(dirname(pointer), 'functions-active.json')
        const staged = file + '.tmp'
        await writeFile(staged, JSON.stringify(receipt) + '\n', { mode: 0o600 })
        await rename(staged, file)
      },
      async load(id) {
        const directory = id === 1 ? artifactDirectory : functionGenerationDirectory(pointer, id)
        if (id !== 1 && await realpath(directory) !== directory) throw new Error('Invalid function generation directory.')
        const candidate = id === 1 ? artifact : await readArtifact(join(directory, 'manifest.json'))
        const policy = previewPolicy(candidate.preview)
        if (!host && candidate.functions.length) throw new Error('restart needed: service function host changed')
        const functionLimits = manifestFunctionLimits(candidate.preview, candidate.functions)
        const declared = functionProducts(candidate)
        const serviceDeclared = functionServiceProducts(candidate)
        const machine = new Set(machineFunctions(candidate))
        if (candidate.functions.length && !localId.test(candidate.serviceId ?? '')) {
          throw new Error('The preview bundle names no service ID for its functions.')
        }
        if (id !== 1) {
          checkGenerationWiring(artifact, generations.current(), candidate, policy, declared, serviceDeclared, machine)
          const pageActors = actors === undefined ? [artifact.preview.actor ?? null] : actors.map(actor => actor.name)
          if (session === undefined && policy.functions.size && pageActors.some(actor => functionPerson(config.preview, actor) === null)) {
            throw new Error('restart needed: service page callers changed')
          }
        }
        let staticFiles
        if (!shared.devUiUrl) {
          const output = join(directory, candidate.staticOutput)
          if (!output.startsWith(directory + sep) || await realpath(output) !== output) {
            throw new Error('Invalid preview static output directory.')
          }
          staticFiles = await collectStaticFiles(output)
          if (!staticFiles.has(policy.page)) throw new Error('The preview output is missing the configured HTML page.')
        }
        const configuration = id === 1 ? config.preview
          : { ...config.preview, functionSecrets: await generationSecrets(candidate, directory) }
        const functions = await Promise.all(candidate.functions.map(async item => {
          const { id: name, timeoutSeconds, bodyBytes } = item
          const secrets = Object.freeze(await readFunctionSecrets(configuration, name))
          const connections = await readFunctionConnections(configuration, item)
          const scrub = functionDiagnosticScrubber(secrets, connections)
          const caFiles = (item.connections ?? []).filter(({ kind }) => kind === 'postgres')
            .map(({ name }) => configuration.functionConnections[name].caFile)
          return {
            name, module: join(directory, 'functions', name + '.mjs'), caFiles, scrub,
            host: {
              productsUrl: new URL(internal.origin).host, secrets, connections,
              bundleDigest: config.preview.bundleDigest ?? '', declarationDigest: candidate.declarationDigest,
              serviceId: candidate.serviceId, limits: { timeoutSeconds, bodyBytes }, dev: { showErrors: true },
            },
            log: line => console.error(functionLogLine(line, scrub)),
          }
        }))
        return {
          staticFiles, functions, policy, functionLimits, functionProducts: declared,
          functionServiceProducts: serviceDeclared, machineFunctions: machine,
          declarationDigest: candidate.declarationDigest, manifest: candidate,
          functionTimeouts: Object.fromEntries(Object.entries(functionLimits)
            .map(([name, limits]) => [name, limits.timeoutSeconds * 1000])),
        }
      },
    })
    listeners.push(generations)
    await generations.start()
    const initial = generations.current()
    shared.generations = generations
    shared.reloadPage = process.env.RSTACK_PREVIEW_NO_WATCH !== '1' && !shared.devUiUrl
    if (host) {
      const functionKey = await readHostKey(host.keyFile)
      const coordinatorKeys = host.coordinatorKeyFiles === undefined ? undefined : Object.fromEntries(await Promise.all(
        Object.entries(host.coordinatorKeyFiles).map(async ([id, file]) => [id, await readHostKey(file)]),
      ))
      const privateHost = await startFunctionHost(undefined, {
        authorize: functionHostAuthorizer(functionKey, config.preview.machine ? {} : coordinatorKeys),
        coordinatorOnly: coordinatorFunctions,
        machineFunctions: initial.machineFunctions,
        port: host.port, generations,
      })
      listeners.push(privateHost)
      await writeFile(join(dirname(configFile), 'application-preview-function-origin'),
        privateHost.origin + '\n', { flag: 'wx', mode: 0o600 })
      shared.application = privateHost.origin
      shared.functionKey = functionKey
      shared.passes = passes
      shared.functionTimeouts = initial.functionTimeouts
      shared.functionLimits = initial.functionLimits
      shared.machine = config.preview.machine
      const audiences = new Map((artifact.routeProducts ?? []).map(product => [product.functionReference ?? product.id, product.audience]))
      audiences.set(artifact.product.id, artifact.product.audience)
      shared.serviceProducts = Object.fromEntries(Object.entries(config.preview.functionServiceCredentials ?? {})
        .map(([role, products]) => [role, Object.fromEntries(Object.entries(products).map(([id, product]) =>
          [id, { ...product, audience: audiences.get(id), authorization: () => readAuthorization(product.authorizationFile) }]))]))
    }
    if (process.env.RSTACK_PREVIEW_NO_WATCH !== '1') generations.watch()
    if (session !== undefined) {
      listeners.push(await startPreviewGateway({
        ...shared,
        origin: config.origin,
        port: config.port,
        productId: artifact.product.id,
        breg: config.breg.baseUrl,
        sessionProducts,
      }))
    } else if (actors === undefined) {
      listeners.push(await startPreviewGateway({
        ...shared,
        origin: config.origin,
        port: config.port,
        productId: artifact.product.id,
        profile: artifact.product.profile,
        person: functionPerson(config.preview, artifact.preview.actor ?? null),
        breg: config.breg.baseUrl,
        authorization: () => readAuthorization(config.preview.authorizationFile),
      }))
    } else {
      // One gateway per actor, each on its own origin over the same static
      // bytes, carrying only that actor's credentials and routes.
      // The run checks readiness on the first actor's origin, so that
      // gateway starts last, once every other actor's gateway listens.
      for (const options of actorGatewayOptions(artifact, actors).reverse()) {
        const review = reviewCredentials.get(options.actor)
        if (review) options.products[casework.id].authorization = review.read
        listeners.push(await startPreviewGateway({ ...shared, ...options, person: functionPerson(config.preview, options.actor) }))
      }
    }
  } catch (error) {
    await closeListeners()
    throw error
  }

  let closing
  function close() {
    closing ??= closeListeners().catch(() => {
      console.error('Cannot close the preview listeners cleanly.')
      process.exitCode = 1
    })
  }
  process.once('SIGTERM', close)
  process.once('SIGINT', close)
}

try {
  await run()
} catch (error) {
  console.error(error instanceof SyntaxError ? 'Invalid preview host input.' : error.message)
  process.exitCode = 1
}

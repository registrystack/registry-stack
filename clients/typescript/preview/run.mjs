import { writeFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { createCallPasses, startCallListener } from './call-pass.mjs'
import {
  artifactDirectory, checkRuntimeConfig, configEnvironment, functionPerson, functionProducts, functionServiceProducts, localId, manifestFunctionLimits,
  machineFunctions, readArtifact, readAuthorization, readFunctionConnections, readFunctionSecrets, readHostKey,
} from './config.mjs'
import { actorGatewayOptions, previewPolicy, startPreviewGateway } from './gateway.mjs'
import { functionHostAuthorizer, startFunctionHost } from './host.mjs'
import { liveReviewSource, reviewAuthorization, startReviewDoor } from './review-door.mjs'

// One line of a function's log, as rstack dev shows it. A line never shows a
// call's credential.
function functionLogLine({ level, function: name, callId, message }) {
  return ('Function ' + name + ' call ' + (callId ?? 'without an ID') + ' [' + level + ']: ' + message)
    .replace(/rsp1_[A-Za-z0-9_-]*/gu, 'rsp1_[removed]')
}

async function run() {
  const configFile = process.env[configEnvironment]
  const artifact = await readArtifact()
  const config = await checkRuntimeConfig(configFile, artifact)
  const actors = config.preview.actors
  const reviewDoor = config.preview.reviewDoor
  const casework = artifact.routeProducts?.find(product => product.kind === 'casework')
  const { coordinatorFunctions } = previewPolicy(artifact.preview)
  for (const file of actors === undefined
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
      publicDirectory: join(artifactDirectory, artifact.staticOutput),
      preview: artifact.preview,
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
    if (host) {
      // A function reaches its declared products only on the run's internal
      // listener, with the pass the gateway mints for each call.
      const functionLimits = manifestFunctionLimits(artifact.preview, artifact.functions)
      // Leave room above the host's admission limits for a call to reach
      // the host and receive its notStarted answer.
      const limit = 16 + Object.values(functionLimits).reduce((sum, limits) => sum + limits.concurrency.perCaller, 0)
      const passes = createCallPasses({ limit })
      const internal = await startCallListener({ passes })
      listeners.push(internal)
      const declared = functionProducts(artifact)
      const handlers = new Map()
      if (artifact.functions.length && !localId.test(artifact.serviceId ?? '')) {
        throw new Error('The preview bundle names no service ID for its functions.')
      }
      for (const item of artifact.functions) {
        const { id: name, timeoutSeconds, bodyBytes } = item
        // What a host gives the binding: the internal listener, the function's
        // own secrets and limits, the digests the build names and the service
        // ID its manifest names.
        const hostCall = Object.freeze({
          productsUrl: new URL(internal.origin).host,
          secrets: Object.freeze(await readFunctionSecrets(config.preview, name)),
          connections: await readFunctionConnections(config.preview, item),
          bundleDigest: config.preview.bundleDigest ?? '',
          declarationDigest: artifact.declarationDigest,
          serviceId: artifact.serviceId,
          limits: Object.freeze({ timeoutSeconds, bodyBytes }),
          log: line => console.error(functionLogLine(line)),
          dev: Object.freeze({ showErrors: true }),
        })
        let module
        try {
          ({ default: module } = await import(new URL('./functions/' + name + '.mjs', import.meta.url)))
        } catch {
          throw new Error('Cannot initialize preview function ' + name + '. Check functions/' + name + '/index.ts.')
        }
        if (typeof module?.handle !== 'function' || typeof module.notStarted !== 'function') {
          throw new Error('functions/' + name + '/index.ts must export default defineFunction(' + JSON.stringify(name) + ', handler).')
        }
        if (module.name !== name) {
          throw new Error('functions/' + name + '/index.ts defines ' + JSON.stringify(module.name)
            + '. The name given to defineFunction must be its folder name.')
        }
        handlers.set(name, { handle: request => module.handle(request, hostCall), notStarted: module.notStarted })
      }
      const functionKey = await readHostKey(host.keyFile)
      const coordinatorKeys = host.coordinatorKeyFiles === undefined ? undefined : Object.fromEntries(await Promise.all(
        Object.entries(host.coordinatorKeyFiles).map(async ([id, file]) => [id, await readHostKey(file)]),
      ))
      const timeouts = Object.fromEntries(Object.entries(functionLimits).map(([name, limits]) => [name, limits.timeoutSeconds * 1000]))
      const privateHost = await startFunctionHost(handlers, {
        authorize: functionHostAuthorizer(functionKey, config.preview.machine ? {} : coordinatorKeys),
        coordinatorOnly: coordinatorFunctions,
        machineFunctions: new Set(machineFunctions(artifact)),
        port: host.port,
        functionLimits,
        functionTimeouts: timeouts,
      })
      listeners.push(privateHost)
      await writeFile(join(dirname(configFile), 'application-preview-function-origin'),
        privateHost.origin + '\n', { flag: 'wx', mode: 0o600 })
      shared.application = privateHost.origin
      shared.functionKey = functionKey
      shared.passes = passes
      shared.functionProducts = declared
      shared.functionServiceProducts = functionServiceProducts(artifact)
      shared.declarationDigest = artifact.declarationDigest
      shared.machine = config.preview.machine
      const audiences = new Map((artifact.routeProducts ?? []).map(product => [product.functionReference ?? product.id, product.audience]))
      audiences.set(artifact.product.id, artifact.product.audience)
      shared.serviceProducts = Object.fromEntries(Object.entries(config.preview.functionServiceCredentials ?? {})
        .map(([role, products]) => [role, Object.fromEntries(Object.entries(products).map(([id, product]) =>
          [id, { ...product, audience: audiences.get(id), authorization: () => readAuthorization(product.authorizationFile) }]))]))
      shared.functionLimits = functionLimits
      shared.functionTimeouts = timeouts
    }
    if (actors === undefined) {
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

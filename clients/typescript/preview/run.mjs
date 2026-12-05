import { writeFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { createCallPasses, releasePath, startCallListener } from './call-pass.mjs'
import {
  artifactDirectory, checkRuntimeConfig, configEnvironment, functionPerson, functionProducts, functionTimeouts,
  machineFunctions, productKinds, readArtifact, readAuthorization, readFunctionSecrets, readHostKey,
} from './config.mjs'
import { actorGatewayOptions, previewPolicy, startPreviewGateway } from './gateway.mjs'
import { functionHostAuthorizer, startFunctionHost } from './host.mjs'

async function run() {
  const configFile = process.env[configEnvironment]
  const artifact = await readArtifact()
  const config = await checkRuntimeConfig(configFile, artifact)
  const actors = config.preview.actors
  const { coordinatorFunctions } = previewPolicy(artifact.preview)
  for (const file of actors === undefined
    ? [config.preview.authorizationFile]
    : actors.flatMap(actor => Object.values(actor.products).map(product => product.authorizationFile))) {
    await readAuthorization(file)
  }
  const listeners = []
  const closeListeners = () => Promise.all(listeners.map(listener => listener.close()))
  try {
    const shared = {
      publicDirectory: join(artifactDirectory, artifact.staticOutput),
      preview: artifact.preview,
    }
    const host = config.preview.functionHost
    if (host) {
      // A function reaches its declared products only on the run's internal
      // listener, with the pass the gateway mints for each call.
      const passes = createCallPasses()
      const internal = await startCallListener({ passes })
      listeners.push(internal)
      const declared = functionProducts(artifact)
      const kinds = productKinds(artifact)
      const handlers = new Map()
      for (const name of artifact.functions) {
        const prepared = Object.freeze({
          name,
          products: Object.freeze(declared[name].map(id =>
            Object.freeze({ id, kind: kinds.get(id), baseUrl: internal.origin + '/registry/' + id }))),
          release: internal.origin + releasePath,
          secrets: await readFunctionSecrets(config.preview, name),
        })
        try {
          const { default: createHandler } = await import(new URL('./functions/' + name + '.mjs', import.meta.url))
          const handler = await createHandler(prepared)
          if (typeof handler !== 'function') throw new TypeError('Expected a request handler.')
          handlers.set(name, handler)
        } catch {
          throw new Error('Cannot initialize preview function ' + name + '. Export the generated defineFunction binding.')
        }
      }
      const functionKey = await readHostKey(host.keyFile)
      const timeouts = Object.fromEntries(Object.entries(functionTimeouts(artifact))
        .map(([name, seconds]) => [name, seconds * 1000]))
      const privateHost = await startFunctionHost(handlers, {
        authorize: functionHostAuthorizer(functionKey),
        coordinatorOnly: coordinatorFunctions,
        machineFunctions: new Set(machineFunctions(artifact)),
        port: host.port,
        functionTimeouts: timeouts,
      })
      listeners.push(privateHost)
      await writeFile(join(dirname(configFile), 'application-preview-function-origin'),
        privateHost.origin + '\n', { flag: 'wx', mode: 0o600 })
      shared.application = privateHost.origin
      shared.functionKey = functionKey
      shared.passes = passes
      shared.functionProducts = declared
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

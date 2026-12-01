import { writeFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { artifactDirectory, checkRuntimeConfig, configEnvironment, readArtifact, readAuthorization, readHostKey } from './config.mjs'
import { compileRoutes, previewPolicy, startPreviewGateway } from './gateway.mjs'
import { functionHostAuthorizer, startFunctionHost } from './host.mjs'

async function run() {
  const configFile = process.env[configEnvironment]
  const artifact = await readArtifact()
  const config = await checkRuntimeConfig(configFile, artifact)
  const actors = config.preview.actors
  for (const file of actors === undefined
    ? [config.preview.authorizationFile]
    : actors.flatMap(actor => Object.values(actor.products).map(product => product.authorizationFile))) {
    await readAuthorization(file)
  }
  const connection = Object.freeze({ ...config.breg })
  const products = Object.freeze({ [artifact.product.id]: connection })
  const handlers = new Map()
  for (const name of artifact.functions) {
    try {
      const { default: createHandler } = await import(new URL('./functions/' + name + '.mjs', import.meta.url))
      const handler = await createHandler({ products })
      if (typeof handler !== 'function') throw new TypeError('Expected a request handler.')
      handlers.set(name, handler)
    } catch {
      throw new Error('Cannot initialize preview function ' + name + '. Export the generated defineFunction binding.')
    }
  }

  const functionKey = await readHostKey(config.preview.functionHost.keyFile)
  const privateHost = await startFunctionHost(handlers, {
    authorize: functionHostAuthorizer(functionKey),
    port: config.preview.functionHost.port,
  })
  const gateways = []
  try {
    await writeFile(join(dirname(configFile), 'application-preview-function-origin'),
      privateHost.origin + '\n', { flag: 'wx', mode: 0o600 })
    const shared = {
      application: privateHost.origin,
      publicDirectory: join(artifactDirectory, artifact.staticOutput),
      preview: artifact.preview,
      functionKey,
    }
    if (actors === undefined) {
      gateways.push(await startPreviewGateway({
        ...shared,
        origin: config.origin,
        port: config.port,
        productId: artifact.product.id,
        profile: artifact.product.profile,
        breg: config.breg.baseUrl,
        authorization: () => readAuthorization(config.preview.authorizationFile),
      }))
    } else {
      // One gateway per actor, each on its own origin over the same static
      // bytes, carrying only that actor's credentials and routes.
      const policy = previewPolicy(artifact.preview)
      const kinds = new Map((artifact.routeProducts ?? []).map(product => [product.id, product.kind]))
      kinds.set(artifact.product.id, 'breg')
      // The run checks readiness on the first actor's origin, so that
      // gateway starts last, once every other actor's gateway listens.
      for (const actor of [...actors].reverse()) {
        const routes = policy.actors.get(actor.name)
        const products = Object.fromEntries(Object.entries(actor.products).map(([id, product]) => [id, {
          origin: product.baseUrl,
          profile: product.profile,
          authorization: () => readAuthorization(product.authorizationFile),
          allows: routes[kinds.get(id)] ?? compileRoutes({}),
        }]))
        const breg = actor.products[artifact.product.id]
        gateways.push(await startPreviewGateway({
          ...shared,
          origin: actor.origin,
          port: actor.port,
          products,
          functionAuthorization: breg ? () => readAuthorization(breg.authorizationFile) : null,
        }))
      }
    }
  } catch (error) {
    await Promise.all([...gateways.map(gateway => gateway.close()), privateHost.close()])
    throw error
  }

  let closing
  function close() {
    closing ??= Promise.all([...gateways.map(gateway => gateway.close()), privateHost.close()]).catch(() => {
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

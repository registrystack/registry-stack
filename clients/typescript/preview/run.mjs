import { writeFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { artifactDirectory, checkRuntimeConfig, configEnvironment, readArtifact, readAuthorization, readHostKey } from './config.mjs'
import { startPreviewGateway } from './gateway.mjs'
import { functionHostAuthorizer, startFunctionHost } from './host.mjs'

async function run() {
  const configFile = process.env[configEnvironment]
  const artifact = await readArtifact()
  const config = await checkRuntimeConfig(configFile, artifact)
  await readAuthorization(config.preview.authorizationFile)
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
  let gateway
  try {
    await writeFile(join(dirname(configFile), 'application-preview-function-origin'),
      privateHost.origin + '\n', { flag: 'wx', mode: 0o600 })
    gateway = await startPreviewGateway({
      origin: config.origin,
      port: config.port,
      productId: artifact.product.id,
      profile: artifact.product.profile,
      breg: config.breg.baseUrl,
      application: privateHost.origin,
      authorization: () => readAuthorization(config.preview.authorizationFile),
      publicDirectory: join(artifactDirectory, artifact.staticOutput),
      preview: artifact.preview,
      functionKey,
    })
  } catch (error) {
    await privateHost.close()
    throw error
  }

  let closing
  function close() {
    closing ??= Promise.all([gateway.close(), privateHost.close()]).catch(() => {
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

// SPDX-License-Identifier: Apache-2.0
// Run only the repository's reviewed, product-free example on the development host.
import { createHash, randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { isDeepStrictEqual } from 'node:util'
import {
  functionHostAuthorizer,
  startFunctionHost,
} from '../../clients/typescript/preview/host.mjs'
import { bundleDigest } from '../../deploy/examples/business-registration/host.mjs'

const id = 'digest-application'
const entry = `functions/${id}.mjs`

export async function buildBundle(root, serviceFile) {
  const { generatePreviewFunctionBinding } =
    await import('../../clients/typescript/generate-service.ts')
  const client = createRequire(new URL('../../clients/typescript/package.json', import.meta.url))
  const { build } = client('esbuild')
  const declaration = await readFile(serviceFile, 'utf8')
  const service = client('yaml').parse(declaration)
  if (!isDeepStrictEqual(service.functions, { [id]: { callers: { coordinator: {} } } })) {
    throw new Error('Only the Coordinator-only permit digest without product access is supported')
  }
  const permit = new URL(
    '../../products/platform/examples/service-previews/permit-review/',
    import.meta.url,
  )
  const source = join(root, 'source')
  const directory = join(root, 'bundle')
  await mkdir(join(source, 'generated'), { recursive: true })
  await mkdir(join(source, 'functions', id), { recursive: true })
  for (const file of ['index.ts', 'digest.ts']) {
    const path = `functions/${id}/${file}`
    const code = await readFile(join(dirname(serviceFile), path))
    if (!code.equals(await readFile(new URL(path, permit)))) {
      throw new Error('This benchmark only runs the reviewed permit digest')
    }
    await writeFile(join(source, path), code)
  }
  await writeFile(
    join(source, 'generated/server.ts'),
    generatePreviewFunctionBinding({
      registers: {},
      functions: { [id]: { page: false, products: {} } },
    }),
  )
  await build({
    // Omit source path comments so a fresh private build has the reviewed digest.
    minifyWhitespace: true,
    alias: {
      '@registrystack/client': fileURLToPath(
        new URL('../../clients/typescript/dist', import.meta.url),
      ),
    },
    entryPoints: [join(source, 'functions', id, 'index.ts')],
    bundle: true,
    platform: 'node',
    target: 'node24',
    format: 'esm',
    outfile: join(directory, entry),
  })
  const manifest = {
    serviceId: service.service.publicService,
    declarationDigest: createHash('sha256').update(declaration).digest('hex'),
    preview: { page: '/', coordinatorFunctions: [id] },
    staticOutput: 'web',
    functionProducts: { [id]: [] },
    functions: [
      {
        id,
        entry,
        secrets: [],
        connections: [],
        timeoutSeconds: 5,
        bodyBytes: 4096,
        concurrency: { perCaller: 8, total: 8 },
      },
    ],
  }
  await mkdir(join(directory, 'web'))
  await writeFile(join(directory, 'web/index.html'), 'Permit review')
  await writeFile(join(directory, 'manifest.json'), JSON.stringify(manifest))
  return { directory, digest: await bundleDigest(directory) }
}

export function coordinatorAuthorizer(key) {
  // The prepared workflow and the function share the digest-application ID.
  return functionHostAuthorizer(randomBytes(32).toString('base64url'), { [id]: key })
}

export async function startPreview(directory, pin, key, port) {
  if ((await bundleDigest(directory)) !== pin) throw new Error('Unexpected development bundle pin')
  const manifest = JSON.parse(await readFile(join(directory, 'manifest.json'), 'utf8'))
  const { timeoutSeconds, bodyBytes, concurrency } = manifest.functions[0]
  const { default: module } = await import(pathToFileURL(join(directory, entry)))
  const context = Object.freeze({
    bundleDigest: pin,
    declarationDigest: manifest.declarationDigest,
    serviceId: manifest.serviceId,
    productsUrl: `unix:${join(directory, 'unused')}`,
    secrets: Object.freeze({}),
    limits: Object.freeze({ timeoutSeconds, bodyBytes }),
    log: () => {},
  })
  const handlers = new Map([
    [
      id,
      {
        handle: (request) => module.handle(request, context),
        notStarted: module.notStarted,
      },
    ],
  ])
  return startFunctionHost(handlers, {
    authorize: coordinatorAuthorizer(key),
    coordinatorOnly: new Set([id]),
    machineFunctions: new Set([id]),
    port,
    functionTimeouts: { [id]: timeoutSeconds * 1000 },
    functionLimits: { [id]: { bodyBytes, concurrency } },
  })
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (process.versions.node.split('.')[0] !== '24') throw new Error('Run with Node 24')
  if (process.argv[2] === 'build') {
    const pin = await buildBundle(process.argv[3], process.argv[4])
    console.log(pin.digest)
  } else if (process.argv[2] === 'serve') {
    // Keep the temporary development key out of argv, environment and logs.
    const key = readFileSync(0, 'utf8')
    const host = await startPreview(process.argv[3], process.argv[4], key, Number(process.argv[5]))
    for (const signal of ['SIGTERM', 'SIGINT']) process.once(signal, () => host.close())
    console.log('ready')
  } else {
    throw new Error('Choose build or serve')
  }
}

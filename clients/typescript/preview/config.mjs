import { createHash } from 'node:crypto'
import { lstat, readFile } from 'node:fs/promises'
import { dirname, isAbsolute, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { isDeepStrictEqual } from 'node:util'
import packageMetadata from '../package.json' with { type: 'json' }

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

export async function readArtifact() {
  const artifact = await readJson(new URL('./manifest.json', import.meta.url))
  if (artifact?.version !== versionLine) {
    throw new Error('Build the preview with the matching Registry Stack client package.')
  }
  return artifact
}

export const artifactDirectory = dirname(fileURLToPath(import.meta.url))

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
  const { authorizationFile, functionHost } = run.preview
  if (typeof authorizationFile !== 'string' || !isAbsolute(authorizationFile)) {
    throw new Error('The preview needs an owner-only run authorization file.')
  }
  const functionPort = functionHost?.port
  if (!Number.isInteger(functionPort) || functionPort < 1 || functionPort > 65535 || functionPort === port
    || `http://127.0.0.1:${functionPort}` === run.breg.baseUrl
    || typeof functionHost.keyFile !== 'string' || !isAbsolute(functionHost.keyFile)) {
    throw new Error('The preview needs the reserved function host port and owner-only host key file.')
  }
  return { schema, runId: run.runId, origin, port, breg: run.breg, preview: run.preview }
}

async function checkCredentialPath(path, runFile) {
  const file = await lstat(path)
  if (dirname(path) !== dirname(runFile) || !file.isFile() || file.isSymbolicLink()
    || file.uid !== process.getuid() || (file.mode & 0o077) !== 0 || file.size > 8192) {
    throw new Error('The preview needs an owner-only run authorization file.')
  }
}

export async function configure({ artifact, deployment, runFile }) {
  const config = await prepareRuntimeConfig({ artifact, deployment, run: await readJson(runFile) })
  await checkCredentialPath(config.preview.authorizationFile, runFile)
  await checkCredentialPath(config.preview.functionHost.keyFile, runFile)
  return config
}

export async function checkRuntimeConfig(configFile, artifact) {
  if (!configFile || !isAbsolute(configFile)) throw new Error('Expected the prepared preview configuration path.')
  const config = await readJson(configFile)
  const checked = await configure({
    artifact,
    deployment: join(artifactDirectory, 'service.yaml'),
    runFile: join(dirname(configFile), 'application-run.json'),
  })
  if (!isDeepStrictEqual(config, checked)) {
    throw new Error('The prepared preview configuration differs from the active run.')
  }
  return checked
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

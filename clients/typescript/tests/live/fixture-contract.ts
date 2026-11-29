import http, { type ClientRequest, type IncomingMessage } from 'node:http'
import { fixtureOrigin } from './fixture-http.ts'

const contractTimeoutMs = 20_000

export async function fetchFixtureContract(
  origin: unknown,
  bearer: string,
  signal?: AbortSignal,
): Promise<{ bytes: Uint8Array; digest: string }> {
  const url = fixtureOrigin(origin) + '/.well-known/registry-adapter/effective-contract'
  signal?.throwIfAborted()
  // Use a request-owned agent with no environment proxy configuration.
  const agentOptions = { keepAlive: false, proxyEnv: {} }
  const agent = new http.Agent(agentOptions)
  const deadline = new AbortController()
  const requestSignal = signal ? AbortSignal.any([signal, deadline.signal]) : deadline.signal
  const timeout = new Error(`Live Adapter effective contract timed out after ${contractTimeoutMs}ms`)
  const timer = setTimeout(() => deadline.abort(timeout), contractTimeoutMs)
  let request: ClientRequest | undefined
  try {
    const response = await new Promise<IncomingMessage>((resolve, reject) => {
      request = http.get(url, {
        agent,
        signal: requestSignal,
        headers: { authorization: `Bearer ${bearer}`, 'accept-encoding': 'identity' },
      }, resolve).once('error', reject)
    })
    const status = response.statusCode ?? 0
    if (status < 200 || status >= 300) {
      throw new Error(`Failed to fetch live Adapter effective contract: HTTP ${status}`)
    }
    const encoding = response.headers['content-encoding']
    if (encoding !== undefined && encoding.trim().toLowerCase() !== 'identity') {
      throw new Error('Live Adapter effective contract requires identity content encoding')
    }
    return await readFixtureContract(response)
  } catch (error) {
    if (requestSignal.reason === timeout) throw timeout
    throw error
  } finally {
    clearTimeout(timer)
    request?.destroy()
    agent.destroy()
  }
}

// Keep the staged file within registry-mcp's MAXIMUM_CONTRACT_BYTES.
const maximumContractBytes = 1024 * 1024

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

export async function readFixtureContract(
  chunks: AsyncIterable<Uint8Array> | Iterable<Uint8Array>,
): Promise<{ bytes: Uint8Array; digest: string }> {
  const buffer = new Uint8Array(maximumContractBytes)
  let size = 0
  for await (const chunk of chunks) {
    if (chunk.byteLength > maximumContractBytes - size) {
      throw new Error('Live Adapter effective contract exceeds the MCP byte limit')
    }
    buffer.set(chunk, size)
    size += chunk.byteLength
  }
  const bytes = buffer.subarray(0, size)
  const invalidEnvelope = 'Invalid live Adapter effective contract envelope'
  let document: unknown
  try {
    document = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes))
  } catch {
    throw new Error(invalidEnvelope)
  }
  if (!isObject(document) ||
      Object.keys(document).some(key => !['apiVersion', 'kind', 'digest', 'contract', 'readiness'].includes(key)) ||
      document.apiVersion !== 'id.registrystack.org/formats/adapter/effective-contract/v1alpha1' ||
      document.kind !== 'AdapterEffectiveContract' ||
      typeof document.digest !== 'string' ||
      document.digest.length !== 71 ||
      !/^sha256:[0-9a-f]{64}$/u.test(document.digest) ||
      !isObject(document.contract)) {
    throw new Error(invalidEnvelope)
  }
  const readiness = document.readiness
  if (readiness !== undefined && readiness !== null &&
      (!isObject(readiness) || Object.keys(readiness).length !== 3 ||
       typeof readiness.ready !== 'boolean' || typeof readiness.configuration !== 'string' ||
       typeof readiness.journal !== 'string')) {
    throw new Error(invalidEnvelope)
  }
  // Stage the original bytes so MCP still performs its native document scan and digest validation.
  return { bytes, digest: document.digest }
}

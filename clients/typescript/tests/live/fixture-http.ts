// Match the listener convention of the owned fixtures and rstack dev products.
export function fixtureOrigin(value: unknown): string {
  if (typeof value === 'string' && /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/u.test(value)) {
    const url = URL.parse(value)
    if (url?.origin === value && url.port !== '') return value
  }
  throw new Error('Expected a numeric loopback HTTP fixture origin with an assigned port')
}

const fixturePaths = {
  adapterContract: '/.well-known/registry-adapter/effective-contract',
  upstreamStats: '/__stats',
} as const

export function fetchFixture(
  origin: unknown,
  endpoint: keyof typeof fixturePaths,
  options?: Pick<RequestInit, 'headers' | 'signal'>,
): Promise<Response> {
  return fetch(fixtureOrigin(origin) + fixturePaths[endpoint], { ...options, redirect: 'error' })
}

// Keep the staged file within registry-mcp's MAXIMUM_CONTRACT_BYTES.
const maximumContractBytes = 1024 * 1024

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

export async function readFixtureContract(response: Response): Promise<{ bytes: Uint8Array; digest: string }> {
  if (!response.ok || !response.body) {
    await response.body?.cancel()
    throw new Error(`Failed to fetch live Adapter effective contract: HTTP ${response.status}`)
  }

  const reader = response.body.getReader()
  const buffer = new Uint8Array(maximumContractBytes)
  let size = 0
  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      if (value.byteLength > maximumContractBytes - size) {
        await reader.cancel()
        throw new Error('Live Adapter effective contract exceeds the MCP byte limit')
      }
      buffer.set(value, size)
      size += value.byteLength
    }
  } finally {
    reader.releaseLock()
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

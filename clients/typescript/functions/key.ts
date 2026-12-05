type Hash = { update(value: Uint8Array | string): Hash; digest(format: 'hex'): string }
const node = (globalThis as { process?: { getBuiltinModule?: (id: string) => unknown } }).process
const nodeCrypto = node?.getBuiltinModule?.('node:crypto') as { createHash(algorithm: 'sha256'): Hash } | undefined
const utf8 = new TextEncoder()

export function deriveFunctionKey(service: string, name: string, caller: string, callKey: string, label: string,
    ...parts: Array<string | number>): string {
  if (nodeCrypto === undefined) throw new TypeError('Deriving an idempotency key requires Node.js.')
  const hash = nodeCrypto.createHash('sha256')
  for (const value of ['registry-function-key/v1', service, name, caller, callKey, label, ...parts]) {
    const bytes = utf8.encode(String(value))
    hash.update(String(bytes.length) + ':').update(bytes)
  }
  return hash.digest('hex')
}

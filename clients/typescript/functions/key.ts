type Hash = { update(value: Uint8Array | string): Hash; digest(format: 'hex'): string }
const node = (globalThis as { process?: { getBuiltinModule?: (id: string) => unknown } }).process
const nodeCrypto = node?.getBuiltinModule?.('node:crypto') as { createHash(algorithm: 'sha256'): Hash } | undefined
const utf8 = new TextEncoder()

type KeyCaller =
  | { readonly kind: 'person'; readonly person: { readonly issuer: string; readonly subject: string } }
  | { readonly kind: 'service'; readonly via: string; readonly clientId: string; readonly role: string | null }
  | { readonly kind: 'public' }

export function functionCallerKey(caller: KeyCaller): string {
  if (caller.kind === 'public') return JSON.stringify(['public'])
  return caller.kind === 'person'
    ? JSON.stringify(['person', caller.person.issuer, caller.person.subject])
    : JSON.stringify(['service', caller.via, caller.clientId, caller.role])
}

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

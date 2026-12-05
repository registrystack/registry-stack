import { type FunctionContext, type FunctionName, type GenericFunctionContext } from './index.ts'
import { deriveFunctionKey } from './key.ts'

type Stubs<T> = T extends (...args: infer A) => infer R ? (...args: A) => R
  : T extends object ? { [K in keyof T]?: Stubs<T[K]> } : T
type Overrides<N extends FunctionName> = {
  [K in keyof FunctionContext<N>]?: K extends 'asCaller' | 'asService' ? Stubs<FunctionContext<N>[K]> : FunctionContext<N>[K]
} & { serviceId?: string; callKey?: string }

const testKey = 'function-test-call'
const testCallId = '0af7651916cd43dd8448eb211c80319c'

function stubbedClients(value: unknown, label: string): object {
  const records = value !== null && typeof value === 'object' ? value as Record<string, unknown> : {}
  return new Proxy(Object.create(null) as object, {
    get(_target, key) {
      if (typeof key !== 'string' || key === 'then') return undefined
      const member = Object.hasOwn(records, key) ? records[key] : undefined
      const path = label + '.' + key
      if (typeof member === 'function') return member.bind(records)
      if (member !== undefined && (typeof member !== 'object' || member === null)) return member
      if (member === undefined && label.includes('.')) {
        return () => { throw new Error(path + ' is not stubbed') }
      }
      return stubbedClients(member, path)
    },
  })
}

/** Supplies a deterministic handler context. Product operations need explicit stubs. */
export function fakeContext<N extends FunctionName>(name: N, overrides?: Overrides<N>): FunctionContext<N> {
  const { serviceId = 'test-service', callKey = testKey, ...given } = (overrides ?? {}) as Partial<GenericFunctionContext>
    & { serviceId?: string; callKey?: string }
  const caller: GenericFunctionContext['caller'] = given.caller ?? {
    kind: 'person', via: 'page', person: { issuer: 'https://issuer.example', subject: 'test-person', signInKind: 'test', claims: {} },
  }
  const callerKey = caller.kind === 'person' ? 'person:' + caller.person.issuer + ':' + caller.person.subject : 'service:' + (caller.role ?? '')
  const deadline = given.deadline ?? new Date(Date.now() + 10_000)
  const ignoredLog = () => {}
  return Object.freeze({
    caller, secrets: {}, signal: new AbortController().signal, deadline, timeLeft: () => Math.max(0, deadline.getTime() - Date.now()),
    idempotencyKey: (label: string, ...parts: Array<string | number>) => deriveFunctionKey(serviceId, name, callerKey, callKey, label, ...parts),
    afterResponse: (work: Promise<unknown>) => { void work.catch(error => given.log?.error(String(error))) },
    callId: testCallId, log: { debug: ignoredLog, info: ignoredLog, warn: ignoredLog, error: ignoredLog },
    basePath: '/api/functions/' + name, version: '0'.repeat(12), ...given,
    asCaller: stubbedClients(given.asCaller, 'asCaller'), asService: stubbedClients(given.asService, 'asService'),
  }) as unknown as FunctionContext<N>
}

function sameBytes(first: Uint8Array, second: Uint8Array): boolean {
  return first.length === second.length && first.every((byte, index) => byte === second[index])
}

/** Calls a handler twice with the same key and checks its observable answers. */
export async function expectRetrySafe<N extends FunctionName>(handler: (request: Request, ctx: FunctionContext<N>) => Response | Promise<Response>,
    request: Request, ctx?: FunctionContext<N>): Promise<void> {
  const headers = new Headers(request.headers)
  const key = headers.get('idempotency-key') ?? testKey
  headers.set('idempotency-key', key)
  const name = (/^\/api\/functions\/([^/]+)/u.exec(new URL(request.url).pathname)?.[1] ?? 'test') as N
  const [first, second] = [new Request(request.clone(), { headers }), new Request(request.clone(), { headers })]
  const context = ctx ?? fakeContext(name, { callKey: key } as Overrides<N>)
  const a = await handler(first, context)
  const body = new Uint8Array(await a.arrayBuffer())
  const descriptors = Object.getOwnPropertyDescriptors(context)
  for (const key of Reflect.ownKeys(descriptors)) {
    const descriptor: PropertyDescriptor = Reflect.get(descriptors, key)
    if (typeof descriptor.value === 'function') descriptor.value = descriptor.value.bind(context)
    if (descriptor.get !== undefined) descriptor.get = descriptor.get.bind(context)
    if (descriptor.set !== undefined) descriptor.set = descriptor.set.bind(context)
  }
  const retry = Object.create(Object.getPrototypeOf(context), {
    ...descriptors,
    callId: { value: context.callId === testCallId ? '1'.repeat(32) : testCallId, enumerable: true },
  }) as FunctionContext<N>
  Object.freeze(retry)
  const b = await handler(second, new Proxy(retry, {
    get(target, key) {
      if (Object.hasOwn(target, key)) return Reflect.get(target, key)
      // An inherited getter or method can use private state on the original.
      const member = Reflect.get(context, key, context)
      return typeof member === 'function' ? member.bind(context) : member
    },
  }))
  if (a.status !== b.status || JSON.stringify([...a.headers]) !== JSON.stringify([...b.headers])
    || !sameBytes(body, new Uint8Array(await b.arrayBuffer()))) {
    throw new Error('Retrying the same function call produced different answers.')
  }
}

import { types } from 'node:util'
import { validRegisterRoutePrefix } from './core.ts'

const apiVersion = 'id.registrystack.org/formats/platform/session-checked-routes/v1alpha1'
const kind = 'PlatformSessionCheckedRoutes'
const products = ['adapter', 'breg', 'casework', 'coordinator', 'documents', 'evidence', 'messaging', 'render', 'scheduling'] as const
const maximumEntries = 64
export const maximumSessionRoutesBytes = 1024 * 1024

const remedies = {
  usage: 'Supply the checked declaration and one MEMBER=ID per browser member.',
  unreadable: 'Supply a readable checked declaration file.',
  'file-type': 'Supply a regular checked declaration file.',
  size: 'Supply a checked declaration of at most 1 MiB.',
  utf8: 'Export the declaration as UTF-8.',
  syntax: 'Use the complete JSON emitted by registry-session.',
  depth: 'Use the emitted declaration with at most four container levels.',
  'duplicate-key': 'Regenerate the declaration with one occurrence of each member.',
  shape: 'Use only the required fields of the checked declaration.',
  envelope: 'Export a supported Session checked-route declaration.',
  bounds: 'Export one to 64 routes and sign-in kinds per route.',
  id: 'Use a canonical local identifier.',
  product: 'Use a declared product supported at this position.',
  prefix: 'Export a trailing-slash public path with ordinary ASCII segments.',
  order: 'Export unique route IDs and sign-in kinds in ascending order.',
  overlap: 'Give each selected route a disjoint prefix tree.',
  binding: 'Bind each installed browser member to exactly one matching declaration row.',
  'prefix-conflict': 'Remove the explicit BReg prefix or make it match the checked prefix.',
  generation: 'Check the register projects, author profiles, compiler versions and output destination.',
} as const

export class CheckedRouteError extends Error {
  readonly reason: keyof typeof remedies

  constructor(reason: keyof typeof remedies, position: string) {
    super('session.checked-routes.' + reason + ' ' + position + '. ' + remedies[reason])
    this.reason = reason
  }
}

type Product = typeof products[number]
interface Route {
  readonly id: string
  readonly product: Product
  readonly prefix: string
  readonly signIns: readonly string[]
}
interface Declaration {
  readonly apiVersion: typeof apiVersion
  readonly kind: typeof kind
  readonly routes: readonly Route[]
}

export interface CheckedSessionInput {
  readonly declaration: unknown
  readonly bindings: Readonly<Record<string, string>>
}

const structuralKeys = new Set(['apiVersion', 'kind', 'routes', 'id', 'product', 'prefix', 'signIns'])

// Check the JSON grammar and duplicate decoded names before materializing objects.
export function decodeSessionRoutes(source: string): Declaration {
  if (Buffer.byteLength(source) > maximumSessionRoutesBytes) throw new CheckedRouteError('size', '/')
  const token = /[ \t\r\n]*("(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|true|false|null|[{}\[\],:])/uy
  let offset = 0
  const next = () => {
    token.lastIndex = offset
    const match = token.exec(source)
    if (match === null) return undefined
    offset = token.lastIndex
    return match[1]
  }
  const value = (first: string | undefined, depth: number, path: string) => {
    const position = path || '/'
    if (first === '{' || first === '[') {
      if (depth > 4) throw new CheckedRouteError('depth', position)
      const names = new Set<string>()
      const close = first === '{' ? '}' : ']'
      let member = next()
      if (member === close) return
      let index = 0
      while (true) {
        if (first === '{') {
          if (!member?.startsWith('"')) throw new CheckedRouteError('syntax', position)
          const name: string = JSON.parse(member)
          if (names.has(name)) throw new CheckedRouteError('duplicate-key', position)
          names.add(name)
          if (next() !== ':') throw new CheckedRouteError('syntax', position)
          value(next(), depth + 1, structuralKeys.has(name) ? path + '/' + name : path)
        } else {
          value(member, depth + 1, path + '/' + index++)
        }
        const separator = next()
        if (separator === close) return
        if (separator !== ',') throw new CheckedRouteError('syntax', position)
        member = next()
      }
    }
    if (first === undefined || ',:]}'.includes(first)) throw new CheckedRouteError('syntax', position)
  }
  value(next(), 1, '')
  if (/[^ \t\r\n]/u.test(source.slice(offset))) throw new CheckedRouteError('syntax', '/')
  return snapshotDeclaration(JSON.parse(source))
}

function plainEntries(value: unknown, position: string): [string, unknown][] {
  if (value === null || typeof value !== 'object' || types.isProxy(value)) throw new CheckedRouteError('shape', position)
  const prototype = Object.getPrototypeOf(value)
  if (prototype !== Object.prototype && prototype !== null) throw new CheckedRouteError('shape', position)
  return Reflect.ownKeys(value).map(key => {
    const descriptor = Object.getOwnPropertyDescriptor(value, key)!
    if (typeof key !== 'string' || !descriptor.enumerable || !('value' in descriptor)) {
      throw new CheckedRouteError('shape', position)
    }
    return [key, descriptor.value]
  })
}

function fields(value: unknown, names: readonly string[], position: string): ReadonlyMap<string, unknown> {
  const entries = new Map(plainEntries(value, position))
  if (entries.size !== names.length || names.some(name => !entries.has(name))) {
    throw new CheckedRouteError('shape', position)
  }
  return entries
}

function arrayItems(value: unknown, position: string): unknown[] {
  if (types.isProxy(value) || !Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype) {
    throw new CheckedRouteError('shape', position)
  }
  if (value.length < 1 || value.length > maximumEntries) throw new CheckedRouteError('bounds', position)
  if (Reflect.ownKeys(value).length !== value.length + 1) throw new CheckedRouteError('shape', position)
  return Array.from({ length: value.length }, (_, index) => {
    const descriptor = Object.getOwnPropertyDescriptor(value, index)
    if (!descriptor?.enumerable || !('value' in descriptor)) throw new CheckedRouteError('shape', position + '/' + index)
    return descriptor.value
  })
}

function localId(value: unknown, position: string): string {
  if (typeof value !== 'string' || !/^[a-z][a-z0-9_-]{0,63}(?![\s\S])/u.test(value)) {
    throw new CheckedRouteError('id', position)
  }
  return value
}

function overlaps(left: string, right: string): boolean {
  return left.toLowerCase().startsWith(right.toLowerCase()) || right.toLowerCase().startsWith(left.toLowerCase())
}

function snapshotDeclaration(value: unknown): Declaration {
  const envelope = fields(value, ['apiVersion', 'kind', 'routes'], '/')
  if (envelope.get('apiVersion') !== apiVersion) throw new CheckedRouteError('envelope', '/apiVersion')
  if (envelope.get('kind') !== kind) throw new CheckedRouteError('envelope', '/kind')
  const routes: Route[] = []
  for (const [index, value] of arrayItems(envelope.get('routes'), '/routes').entries()) {
    const path = '/routes/' + index
    const row = fields(value, ['id', 'product', 'prefix', 'signIns'], path)
    const id = localId(row.get('id'), path + '/id')
    if (routes.length && routes.at(-1)!.id >= id) throw new CheckedRouteError('order', path + '/id')
    const product = products.find(product => product === row.get('product'))
    if (product === undefined) throw new CheckedRouteError('product', path + '/product')
    const prefix = row.get('prefix')
    if (typeof prefix !== 'string' || prefix.length > 256
      || !/^\/[a-zA-Z0-9_.:-]+(?:\/[a-zA-Z0-9_.:-]+)*\/(?![\s\S])/u.test(prefix)
      || !validRegisterRoutePrefix(prefix) || overlaps(prefix, '/session/')) {
      throw new CheckedRouteError('prefix', path + '/prefix')
    }
    if (routes.some(route => overlaps(route.prefix, prefix))) throw new CheckedRouteError('overlap', path + '/prefix')
    const signIns = arrayItems(row.get('signIns'), path + '/signIns')
      .map((kind, index) => localId(kind, path + '/signIns/' + index))
    if (signIns.some((kind, index) => index > 0 && signIns[index - 1]! >= kind)) {
      throw new CheckedRouteError('order', path + '/signIns')
    }
    routes.push(Object.freeze({ id, product, prefix, signIns: Object.freeze(signIns) }))
  }
  return Object.freeze({ apiVersion, kind, routes: Object.freeze(routes) })
}

export interface CheckedMember {
  name: string
  kind: 'breg' | 'adapter'
  routePrefix?: string
}

// The private result contains only checked prefixes, keyed by known service members.
export function checkedPrefixes(input: CheckedSessionInput, members: readonly CheckedMember[], installed: readonly string[]): ReadonlyMap<string, string> {
  const snapshot = fields(input, ['declaration', 'bindings'], '--session-routes')
  const { routes } = snapshotDeclaration(snapshot.get('declaration'))
  const bindings = plainEntries(snapshot.get('bindings'), '--session-route')
  const breg = members.filter(member => member.kind === 'breg')
  if (breg.length !== 1) throw new CheckedRouteError('binding', '--register')
  const browserProducts = new Map([[breg[0]!.name, 'breg']])
  if (installed.includes('evidence') || installed.includes('scheduling')) throw new CheckedRouteError('product', '--products')
  for (const product of installed) {
    if (product === 'casework' || product === 'documents') browserProducts.set(product, product)
  }
  if (routes.length !== browserProducts.size || bindings.length !== routes.length) {
    throw new CheckedRouteError('binding', '--session-route')
  }
  const byId = new Map(routes.map(route => [route.id, route]))
  const used = new Set<string>()
  const prefixes = new Map<string, string>()
  for (const [index, [member, binding]] of bindings.entries()) {
    const position = '--session-route/' + index
    const id = localId(binding, position)
    const route = byId.get(id)
    if (route === undefined || used.has(id) || route.product !== browserProducts.get(member)) {
      throw new CheckedRouteError('binding', position)
    }
    used.add(id)
    prefixes.set(member, route.prefix)
  }
  const { name, routePrefix } = breg[0]!
  if (routePrefix !== undefined && (!validRegisterRoutePrefix(routePrefix)
    || routePrefix.replace(/\/$/u, '') !== prefixes.get(name)!.slice(0, -1))) {
    throw new CheckedRouteError('prefix-conflict', '--route-prefix')
  }
  return prefixes
}

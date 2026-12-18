/**
 * `ctx.store`: the common collection binding and the memory store.
 *
 * The binding owns every rule: key and value checks, the size count, option checks, serialising
 * and parsing. A host store only keeps entries, carries values as JSON text and times as
 * milliseconds, and knows nothing of limits. Every host therefore behaves alike by construction.
 */

export type StoreErrorCode = 'store.invalid-key' | 'store.invalid-value' | 'store.too-large' | 'store.unavailable'

/** A store refusal an author can catch by code. */
export class StoreError extends Error {
  readonly code: StoreErrorCode

  constructor(code: StoreErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options)
    this.name = 'StoreError'
    this.code = code
  }
}

export interface StoreEntry {
  readonly value: unknown
  readonly version: string
  /** Absent when the entry does not expire. */
  readonly expiresAt?: Date
}

export interface StoreListEntry extends StoreEntry {
  readonly key: string
}

export interface StorePutOptions {
  readonly ifAbsent?: boolean
  readonly ifVersion?: string
  /** Whole seconds, from 1 to 31,622,400. Without it the entry does not expire. */
  readonly ttl?: number
}

export interface StoreListOptions {
  readonly prefix?: string
  readonly after?: string
  /** An integer from 1 to 1,000. Defaults to 100. */
  readonly limit?: number
}

/** One collection on `ctx.store`. A failed condition gives `null` or `false`, not an error. */
export interface StoreCollection {
  get(key: string): Promise<StoreEntry | null>
  /** Replaces the entry whole and gives its new version, or `null` when the condition fails. */
  put(key: string, value: unknown, options?: StorePutOptions): Promise<string | null>
  delete(key: string, options?: { readonly ifVersion?: string }): Promise<boolean>
  /** Entries ordered by key bytes. `next` is the last key, present only when another entry follows. */
  list(options?: StoreListOptions): Promise<{ readonly entries: StoreListEntry[]; readonly next?: string }>
}

export interface HostStoreEntry {
  readonly value: string
  readonly version: string
  /** Milliseconds since the epoch. */
  readonly expiresAt?: number
}

/** The host side of `ctx.store`: storage only. Expired entries are absent to every operation. */
export interface HostStore {
  get(collection: string, key: string): Promise<HostStoreEntry | null>
  put(collection: string, key: string, value: string,
    options: { readonly ifAbsent?: true; readonly ifVersion?: string; readonly ttlMs?: number }): Promise<string | null>
  delete(collection: string, key: string, options: { readonly ifVersion?: string }): Promise<boolean>
  list(collection: string, options: { readonly prefix?: string; readonly after?: string; readonly limit: number }):
    Promise<{ readonly entries: ReadonlyArray<HostStoreEntry & { readonly key: string }>; readonly next?: string }>
}

export type WriteOutcome = 'written' | 'not-written' | 'unknown'
/** Starts observing one write that is about to be sent and gives the function that settles it. */
export type ObserveWrite = () => (outcome: WriteOutcome) => void

const utf8 = new TextEncoder()
/** @internal The collection name rule, shared with the binding generator. */
export const collectionName = /^[a-z](?:[a-z0-9-]{0,28}[a-z0-9])?$/u
const keyRefused = /[\p{Cc}\p{Cs}]/u
const valueRefused = /[\u0000\p{Cs}]/u
const maxKeyBytes = 512
const maxValueBytes = 65_536
const maxValueLevels = 100
const maxTtl = 31_622_400

function checkOptions(options: unknown, allowed: readonly string[]): Record<string, unknown> {
  if (options === undefined) return {}
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw new TypeError('Store options must be an object.')
  }
  for (const name of Reflect.ownKeys(options)) {
    if (typeof name !== 'string' || !allowed.includes(name)) throw new TypeError('Unknown store option ' + String(name) + '.')
  }
  return options as Record<string, unknown>
}

function checkKey(key: unknown, allowEmpty = false): string {
  if (typeof key !== 'string' || keyRefused.test(key)
    || (!allowEmpty && key.length === 0) || utf8.encode(key).length > maxKeyBytes) {
    throw new StoreError('store.invalid-key', 'A store key is 1 to 512 bytes of UTF-8 with no control character.')
  }
  return key
}

function checkVersion(version: unknown): string | undefined {
  if (version !== undefined && typeof version !== 'string') throw new TypeError('ifVersion must be a version string.')
  return version
}

const tooDeep = Symbol('too deep')
const boxed = (value: object) => value instanceof String || value instanceof Number || value instanceof Boolean

function serialise(value: unknown): string {
  let text: string | undefined
  // Each array or object written is one level below its holder. Counting in the replacer stops the
  // write before it nests past the rule, so no backend or engine limit is ever reached.
  const levels = new WeakMap<object, number>()
  try {
    text = JSON.stringify(value, function (this: object, _name: string, member: unknown) {
      if (typeof member === 'object' && member !== null && !boxed(member)) {
        const level = (levels.get(this) ?? 0) + 1
        if (level > maxValueLevels) throw tooDeep
        levels.set(member, level)
      }
      return member
    })
  } catch (cause) {
    if (cause === tooDeep) {
      throw new StoreError('store.invalid-value', 'A store value nests at most 100 levels of arrays and objects.')
    }
    throw new TypeError('A store value must be something JSON.stringify can write.', { cause })
  }
  if (text === undefined) throw new TypeError('A store value must be something JSON.stringify can write.')
  // The written text is checked, not the value, so boxed strings and toJSON results are seen as stored.
  let refused = false
  JSON.parse(text, (name: string, member: unknown) => {
    if (valueRefused.test(name) || typeof member === 'string' && valueRefused.test(member)) refused = true
    return member
  })
  if (refused) throw new StoreError('store.invalid-value', 'A store value cannot hold U+0000 or a lone surrogate.')
  if (utf8.encode(text).length > maxValueBytes) {
    throw new StoreError('store.too-large', 'A store value is at most 65,536 bytes of JSON text.')
  }
  return text
}

function entry(stored: HostStoreEntry): StoreEntry {
  return {
    value: JSON.parse(stored.value) as unknown,
    version: stored.version,
    ...(stored.expiresAt === undefined ? {} : { expiresAt: new Date(stored.expiresAt) }),
  }
}

async function reach<T>(operation: () => Promise<T>): Promise<T> {
  try {
    return await operation()
  } catch (cause) {
    throw new StoreError('store.unavailable', 'The store could not be reached.', { cause })
  }
}

async function write<T>(observe: ObserveWrite | undefined, send: () => Promise<T>, written: (result: T) => boolean): Promise<T> {
  const settle = observe?.()
  let result: T
  try {
    result = await reach(send)
  } catch (error) {
    settle?.('unknown')
    throw error
  }
  settle?.(written(result) ? 'written' : 'not-written')
  return result
}

/** @internal Binds one named collection of a host store. Generated bindings and test contexts share it. */
export function storeCollection(host: HostStore, collection: string, observe?: ObserveWrite): StoreCollection {
  if (!collectionName.test(collection)) throw new TypeError('Unknown store collection ' + JSON.stringify(collection) + '.')
  return Object.freeze({
    async get(key: string) {
      checkKey(key)
      const stored = await reach(() => host.get(collection, key))
      return stored === null ? null : entry(stored)
    },
    async put(key: string, value: unknown, options?: StorePutOptions) {
      const { ifAbsent, ifVersion, ttl } = checkOptions(options, ['ifAbsent', 'ifVersion', 'ttl'])
      if (ifAbsent !== undefined && typeof ifAbsent !== 'boolean') throw new TypeError('ifAbsent must be a boolean.')
      const version = checkVersion(ifVersion)
      if (ifAbsent !== undefined && version !== undefined) throw new TypeError('A put takes ifAbsent or ifVersion, not both.')
      if (ttl !== undefined && (typeof ttl !== 'number' || !Number.isInteger(ttl) || ttl < 1 || ttl > maxTtl)) {
        throw new TypeError('ttl is whole seconds from 1 to 31,622,400.')
      }
      checkKey(key)
      const text = serialise(value)
      const sent = {
        ...(ifAbsent === true ? { ifAbsent: true as const } : {}),
        ...(version === undefined ? {} : { ifVersion: version }),
        ...(ttl === undefined ? {} : { ttlMs: ttl * 1000 }),
      }
      return write(observe, () => host.put(collection, key, text, sent), result => result !== null)
    },
    async delete(key: string, options?: { readonly ifVersion?: string }) {
      const version = checkVersion(checkOptions(options, ['ifVersion']).ifVersion)
      checkKey(key)
      return write(observe, () => host.delete(collection, key, version === undefined ? {} : { ifVersion: version }),
        result => result)
    },
    async list(options?: StoreListOptions) {
      const { prefix, after, limit = 100 } = checkOptions(options, ['prefix', 'after', 'limit'])
      if (typeof limit !== 'number' || !Number.isInteger(limit) || limit < 1 || limit > 1000) {
        throw new TypeError('limit is an integer from 1 to 1,000.')
      }
      const sent = {
        ...(prefix === undefined ? {} : { prefix: checkKey(prefix, true) }),
        ...(after === undefined ? {} : { after: checkKey(after) }),
        limit,
      }
      const page = await reach(() => host.list(collection, sent))
      return {
        entries: page.entries.map(stored => ({ key: stored.key, ...entry(stored) })),
        ...(page.next === undefined ? {} : { next: page.next }),
      }
    },
  })
}

type MemoryEntry = { value: string; version: string; expiresAt?: number }

function compareBytes(first: string, second: string): number {
  const [a, b] = [utf8.encode(first), utf8.encode(second)]
  for (let index = 0; index < Math.min(a.length, b.length); index++) {
    if (a[index] !== b[index]) return a[index]! - b[index]!
  }
  return a.length - b.length
}

/** A host store in memory, with the same versions, conditions, expiry and order as the PostgreSQL store. */
export function memoryStore(options: { now?: () => Date } = {}): HostStore {
  const now = () => (options.now?.() ?? new Date()).getTime()
  const collections = new Map<string, Map<string, MemoryEntry>>()
  let sequence = 0
  const entries = (collection: string) => {
    let found = collections.get(collection)
    if (found === undefined) collections.set(collection, found = new Map())
    return found
  }
  const live = (collection: string, key: string) => {
    const stored = entries(collection).get(key)
    if (stored?.expiresAt !== undefined && stored.expiresAt <= now()) {
      entries(collection).delete(key)
      return undefined
    }
    return stored
  }
  return Object.freeze({
    async get(collection: string, key: string) {
      const stored = live(collection, key)
      return stored === undefined ? null : { ...stored }
    },
    async put(collection: string, key: string, value: string,
      { ifAbsent, ifVersion, ttlMs }: { ifAbsent?: true; ifVersion?: string; ttlMs?: number }) {
      const stored = live(collection, key)
      if (ifAbsent && stored !== undefined) return null
      if (ifVersion !== undefined && stored?.version !== ifVersion) return null
      const version = String(++sequence)
      entries(collection).set(key, { value, version, ...(ttlMs === undefined ? {} : { expiresAt: now() + ttlMs }) })
      return version
    },
    async delete(collection: string, key: string, { ifVersion }: { ifVersion?: string }) {
      const stored = live(collection, key)
      if (stored === undefined || ifVersion !== undefined && stored.version !== ifVersion) return false
      return entries(collection).delete(key)
    },
    async list(collection: string, { prefix = '', after, limit }: { prefix?: string; after?: string; limit: number }) {
      const keys = [...entries(collection).keys()]
        .filter(key => key.startsWith(prefix) && (after === undefined || compareBytes(key, after) > 0)
          && live(collection, key) !== undefined)
        .sort(compareBytes)
        .slice(0, limit + 1)
      const page = keys.slice(0, limit).map(key => ({ key, ...entries(collection).get(key)! }))
      return { entries: page, ...(keys.length > limit ? { next: page.at(-1)!.key } : {}) }
    },
  })
}

import type { Answer, CallOptions, Operation, Transport } from '../core.ts'

/** Descriptive fields from a caller's Registry Metadata v2. Grants and input schemas are omitted. */
export interface RegistryMetadata {
  id: string
  version: string
  revision: string
  recordTypes: { id: string; route: string }[]
  actions?: {
    id: string
    display: { label?: string; description?: string }
    execution: { mode: 'immediate' } | { mode: 'proposal'; review: 'none' | 'required'; application: 'manual' | 'automatic' }
  }[]
}

function check(valid: unknown): asserts valid {
  if (!valid) throw new TypeError('Invalid Registry Metadata v2 summary')
}

function object(value: unknown): asserts value is Record<string, unknown> {
  check(value !== null && typeof value === 'object' && !Array.isArray(value))
}

function identifier(value: unknown): string {
  check(typeof value === 'string' && /^[a-z][a-z0-9_.-]{0,127}$/u.test(value))
  return value
}

function action(value: unknown): NonNullable<RegistryMetadata['actions']>[number] {
  object(value)
  object(value.display)
  object(value.execution)
  const { label, description } = value.display
  check(label === undefined || typeof label === 'string')
  check(description === undefined || typeof description === 'string')
  const display = { ...(label === undefined ? {} : { label }), ...(description === undefined ? {} : { description }) }
  const { mode, review, application } = value.execution
  const id = identifier(value.id)
  if (mode === 'immediate') {
    check(review === undefined && application === undefined)
    return { id, display, execution: { mode } }
  }
  check(mode === 'proposal' && (review === 'none' || review === 'required')
    && (application === 'manual' || application === 'automatic'))
  return { id, display, execution: { mode, review, application } }
}

// Validate only the summary fields we return. Refusals use the register's
// generated problem validators, like a full metadata read.
const metadata: Operation = {
  product: 'breg', method: 'GET', path: '/v1/registry', accessProfileParameter: true,
  responses: { 200: [{ mode: 'json', mediaType: 'application/json' }] },
  filterJson(value, reflectsCredential): RegistryMetadata {
    object(value)
    const { metadataVersion, version, revision, recordTypes, actions, operations } = value
    check(metadataVersion === '2' && Array.isArray(recordTypes) && Array.isArray(operations))
    check(typeof version === 'string' && version.length > 0 && !/\p{Cc}/u.test(version)
      && new TextEncoder().encode(version).length <= 128)
    check(typeof revision === 'string' && /^sha256:[0-9a-f]{64}$/u.test(revision))
    check(actions === undefined || Array.isArray(actions))
    const result = {
      id: identifier(value.id), version, revision,
      recordTypes: recordTypes.map((record: unknown) => {
        object(record)
        return { id: identifier(record.id), route: identifier(record.route) }
      }),
      ...(actions === undefined ? {} : { actions: actions.map(action) }),
    }
    check(!reflectsCredential(result))
    return result
  },
}

export function withRegistryMetadata<T extends object>(
  { register, scoped }: { register: T; scoped: Transport },
  problemValidators: Operation['problemValidators'],
) {
  if ((globalThis as { document?: unknown }).document !== undefined) throw new TypeError('Registry metadata requires a server client.')
  return Object.assign(register, {
    registryMetadata({ signal, maxResponseBytes }: Pick<CallOptions, 'signal' | 'maxResponseBytes'> = {}): Promise<Answer<RegistryMetadata>> {
      return scoped.call({ ...metadata, problemValidators }, { signal, maxResponseBytes })
    },
  })
}

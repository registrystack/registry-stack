import { readFileSync, writeFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { basename, dirname, relative, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

import type { RequiredFilterAlternative } from './core.ts'
import { checkInstalledClient, generatedVersionComment, packageName, packageVersion } from './generator-package.ts'

type Node = Record<string, any>
const quote = JSON.stringify
const escape = (key: string) => key.replaceAll('~', '~0').replaceAll('/', '~1')
const unescape = (key: string) => key.replaceAll('~1', '/').replaceAll('~0', '~')
const child = (pointer: string, key: string) => pointer + '/' + escape(key)
const fail = (pointer: string, reason: string): never => { throw new Error(pointer + ': ' + reason) }

export const serverOnly: readonly string[] = ['evidence-oid4vci', 'notifications', 'document-generation']

const unconstrained: Record<string, readonly string[]> = {
  'Registry Booking API': ['/components/schemas/AppointmentHistoryEntryDocument/properties/detail'],
  'Registry Casework API': [
    'ReviewAnswerSubmission/properties/display',
    'ReviewGroupSnapshot/properties/display',
    'ReviewHistoryEntry/properties/detail', 'ReviewPolicy/properties/displaySchema',
    'ReviewPolicy/properties/resultSchema', 'ReviewPolicyClosure/properties/displaySchema',
    'ReviewPolicyClosure/properties/resultSchema', 'ReviewTaskContext/properties/resultConstraints',
    'ReviewTaskContextData/oneOf/0/properties/snapshot', 'ReviewTaskDraft/properties/body',
    'ReviewTaskDraftInput/properties/body', 'RoutingPredicate/oneOf/0/properties/equals',
    'RoutingPredicate/oneOf/1/properties/oneOf/items',
  ].map(pointer => '/components/schemas/' + pointer),
  'Registry Flow': [
    '/components/schemas/HookEnvelope/properties/data',
    '/components/schemas/Status/properties/output',
    '/components/schemas/OwnRun/properties/output',
  ],
  'Registry Notifications API': [
    '/components/schemas/SubmitMessageRequest/properties/data',
    '/components/schemas/TemplatePreviewRequest/properties/data',
    '/paths/~1v1~1provider-callbacks~1{provider_id}/post/requestBody/content/application~1json/schema',
    '/paths/~1v1~1provider-callbacks~1{provider_id}~1{token}/post/requestBody/content/application~1json/schema',
    '/paths/~1v1~1provider-callbacks~1{providerId}/post/requestBody/content/application~1json/schema',
    '/paths/~1v1~1provider-callbacks~1{providerId}~1{token}/post/requestBody/content/application~1json/schema',
  ],
}

// Receipt lookups read a retained answer under the caller's original key. The documents
// carry no machine-readable mark for a keyed read, so they are listed by contract and route.
// A keyed operation that looks like a read and is not listed stops the generator.
const receiptLookups: Record<string, readonly string[]> = {
  'Registry Casework API': ['get /v1/review-submissions/acceptance'],
  'Registry Stack Document Store API': ['post /v1/document-reservation-receipts', 'post /v1/documents/{documentId}/grant-receipts'],
  'Registry Notifications API': ['post /v1/messages/receipt'],
  'Registry Booking API': ['post /v1/appointments/receipt'],
}
// A settlement closes the key of an earlier request. A generated key would close nothing and
// still report the request as closed, so these writes need the caller's original key too.
const keySettlements: Record<string, readonly string[]> = {
  'Registry Stack Document Store API': ['post /v1/document-reservation-settlements', 'post /v1/documents/{documentId}/grant-settlements'],
  'Registry Notifications API': ['post /v1/messages/settle'],
}
const actionReceiptFields = ['lookupReceipt', 'observeReceipt', 'settleReceipt']

function looksLikeRead(id: string, path: string, operation: Node): boolean {
  return /^(?:read|get|list|lookup|search|find|fetch)(?![a-z])/u.test(id)
    || /\/receipts?$/u.test(path)
    || /^read\b/iu.test(String(operation.summary ?? ''))
    || operation['x-booking-authority'] === 'reads-scope'
}

interface QueryProfile {
  profile: string
  maximumPageSize: number
  allowCount: boolean
  selectable: string[]
  filterable: { property: string; operators: string[] }[]
  sortable: { property: string; directions: string[] }[]
  requiredFilters?: RequiredFilterAlternative[]
}
const maxRequiredFilterMinimumLength = 1024
const filterOperators = new Set(['equals', 'in', 'range', 'is-null', 'is-not-null', 'prefix', 'contains', 'within'])
// A property name goes into a $filter, $orderby or $select value as written, so it must be a
// plain identifier.
const queryProperty = /^[A-Za-z_][A-Za-z0-9_.-]*$/u

// Reads the query profiles a BReg list operation publishes, in either form, and refuses any
// shape this client cannot type. Undefined when the operation publishes none.
function queryProfiles(operation: Node, pointer: string): QueryProfile[] | undefined {
  const several = operation['x-registry-queryProfiles']
  const one = operation['x-registry-queryProfile']
  if (several !== undefined && one !== undefined) fail(pointer, 'both x-registry-queryProfiles and x-registry-queryProfile')
  if (several === undefined && one === undefined) return undefined
  const entries: [string | undefined, Node, string][] = one !== undefined
    ? [[undefined, one, child(pointer, 'x-registry-queryProfile')]]
    : several && typeof several === 'object' && !Array.isArray(several)
      ? members(several).map(([key, value]) => [key, value, child(child(pointer, 'x-registry-queryProfiles'), key)])
      : fail(child(pointer, 'x-registry-queryProfiles'), 'expected an object of query profiles')
  if (!entries.length) fail(pointer, 'expected at least one query profile')
  const names = (value: unknown, at: string): string[] => {
    if (!Array.isArray(value)) return fail(at, 'expected a list of property names')
    value.forEach((name, index) => {
      if (typeof name !== 'string' || !queryProperty.test(name)) fail(child(at, String(index)), 'expected a property name')
    })
    return value
  }
  return entries.map(([key, value, at]) => {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return fail(at, 'expected a query profile')
    if (typeof value.profile !== 'string' || (key !== undefined && value.profile !== key)) fail(at, 'profile does not match its name')
    if (value.kind !== 'list') fail(at, 'only list query profiles are supported')
    if (!Number.isSafeInteger(value.maximumPageSize) || value.maximumPageSize < 1) fail(at, 'expected a maximum page size of at least 1')
    if (typeof value.allowCount !== 'boolean') fail(at, 'expected allowCount')
    const selectable = names(value.selectableProperties, child(at, 'selectableProperties'))
    const listOf = (field: string, member: string, allowed: Set<string>) => {
      const list = value[field]
      if (!Array.isArray(list)) return fail(child(at, field), 'expected a list')
      return list.map((entry: Node, index: number) => {
        const entryAt = child(child(at, field), String(index))
        if (!entry || typeof entry.property !== 'string' || !queryProperty.test(entry.property)) fail(entryAt, 'expected a property name')
        if (!Array.isArray(entry[member]) || !entry[member].length || entry[member].some((item: unknown) => !allowed.has(item as string))) {
          fail(entryAt, 'unsupported ' + member)
        }
        return { property: entry.property as string, [member]: entry[member] as string[] }
      })
    }
    const filterable = listOf('filterableProperties', 'operators', filterOperators) as QueryProfile['filterable']
    const sortable = listOf('sortableProperties', 'directions', new Set(['asc', 'desc'])) as QueryProfile['sortable']
    const profile: QueryProfile = { profile: value.profile, maximumPageSize: value.maximumPageSize, allowCount: value.allowCount,
      selectable, filterable, sortable }
    const required: unknown = value.requiredFilters
    if (required !== undefined) {
      const requiredAt = child(at, 'requiredFilters')
      if (!Array.isArray(required)) {
        return fail(requiredAt, 'expected a list of required filter alternatives')
      }
      // BReg publishes an empty list for a profile that requires no filter.
      if (required.length) {
        profile.requiredFilters = required.map((alternative: unknown, index: number): RequiredFilterAlternative => {
          const alternativeAt = child(requiredAt, String(index))
          if (!alternative || typeof alternative !== 'object' || Array.isArray(alternative)) {
            return fail(alternativeAt, 'expected a required filter alternative object')
          }
          const entry = alternative as Record<string, unknown>
          for (const entryKey of Object.keys(entry)) {
            if (entryKey !== 'fields' && entryKey !== 'minimumLength') {
              return fail(child(alternativeAt, entryKey), 'unsupported required filter property')
            }
          }
          const fieldsAt = child(alternativeAt, 'fields')
          const rawFields = names(entry.fields, fieldsAt)
          if (!rawFields.length) return fail(fieldsAt, 'expected at least one property')
          const seen = new Set<string>()
          const fields = rawFields.map((name, position) => {
            const fieldAt = child(fieldsAt, String(position))
            if (seen.has(name)) return fail(fieldAt, 'duplicate required filter property')
            seen.add(name)
            if (!filterable.some(filter => filter.property === name && filter.operators.includes('equals'))) {
              return fail(fieldAt, 'required filter is not an equality filter')
            }
            return name
          })
          if (!Object.hasOwn(entry, 'minimumLength')) return { fields }
          const minimumLength = entry.minimumLength
          if (typeof minimumLength !== 'number' || !Number.isSafeInteger(minimumLength)
            || minimumLength < 1 || minimumLength > maxRequiredFilterMinimumLength) {
            return fail(child(alternativeAt, 'minimumLength'), 'expected a minimumLength from 1 to ' + maxRequiredFilterMinimumLength)
          }
          return { fields, minimumLength }
        })
      }
    }
    return profile
  })
}

const patternSites = new Set([
  '/components/schemas/AnswerSource/properties/question',
  '/components/schemas/AnswerSource/properties/result',
  '/components/schemas/ReviewAnswerRole/properties/question',
  '/components/schemas/ReviewAnswerRole/properties/result',
  '/components/schemas/TaskTemplate/properties/subjects',
  '/components/schemas/RoutingCondition/properties/fields',
])
const annotations = new Set([
  '$id', '$schema', 'default', 'description', 'example', 'examples', 'title', 'format', 'writeOnly',
  'readOnly', 'deprecated', 'discriminator', 'contentEncoding', 'contentMediaType',
])
const keywords = new Set([
  '$ref', '$defs', 'type', 'nullable', 'const', 'enum', 'properties', 'required', 'prefixItems', 'items',
  'additionalProperties', 'patternProperties', 'propertyNames', 'allOf', 'anyOf', 'oneOf', 'not',
  'if', 'then', 'else', 'dependentRequired', 'minimum', 'maximum', 'minItems', 'maxItems',
  'minLength', 'maxLength', 'minProperties', 'maxProperties', 'uniqueItems', 'pattern',
])
function unicodePattern(pattern: string, pointer: string): string {
  const normalized = pattern.replace(/(\\+)"/gu, (_, slashes: string) =>
    (slashes.length % 2 === 0 ? slashes : slashes.slice(1)) + '"')
  try { new RegExp(normalized, 'u') } catch { fail(pointer, 'unsupported regular expression') }
  return normalized
}

const methods = new Set(['get', 'put', 'post', 'delete', 'options', 'head', 'patch', 'trace'])
const record = '[a-z0-9][a-z0-9-]*'
// BReg puts the declared action ID directly in the path (immediate_actions.rs).
const actionId = '[a-z][a-z0-9_-]{0,63}'
const bregRoutes = [
  'records/' + record + '(?::(?:get|lookup|batch|snapshot|current|as-of)|/ingestion-runs' +
    '(?:/\\{run_id\\}(?:/(?:cancel|chunks(?:/\\{chunk_index\\}/receipt)?))?)?|/\\{record_id\\}' +
    '(?:/(?:' + record + '|attachments/' + record + '|revisions/\\{revision\\}))?)?',
  'actions/' + actionId + '(?:/(?:proposals|availability|target-conditions))?',
  'proposals(?:/review-context|/\\{proposal_id\\}(?:/(?:apply|cancel|edit|rebase|retry|revise|review-context|' +
    'review-status|task-grant-context|submit|submissions/\\{submission_version\\}|attachments/' + record +
    '|additions/(?:' + record + '|\\{addition_id\\})|additional-forms/\\{form_id\\}|asks/\\{ask_id\\}/answer))?)?',
  'statistics/' + record + '(?::(?:live|exact)|/releases(?::(?:series|definitions)|/\\{period\\}' +
    '(?:/versions(?::dry-run|/\\{version\\}(?:/withdrawal)?)?)?)?)',
  'statistics:batch-read',
  'external-views/' + record + '/' + record + '/records(?:/\\{root\\}(?:/refresh)?)?',
  'external-refresh-plans/\\{plan\\}/source-changes',
  'acting-for/parties',
  'mandate-checks',
  'review-completions',
]
const bregRoute = new RegExp('^/v1/(?:' + bregRoutes.join('|') + ')$')
const bregProbePaths = new Set(['/health', '/ready'])
const bregMetadataPaths = new Set(['/openapi.json', '/v1/registry', '/v1/schemas/{record_type_id}'])
// QGIS connects directly to the /v1/gis adapter. Native SDK GIS uses /v1/records.
const bregExcludedGisPaths = new Set([
  '/v1/gis',
  '/v1/gis/api',
  '/v1/gis/conformance',
  '/v1/gis/collections',
  '/v1/gis/collections/{collection}',
  '/v1/gis/collections/{collection}/items',
])
const bregBatchGet = new RegExp('^/v1/records/' + record + ':get$')
const bregIngestionRunList = new RegExp('^/v1/records/' + record + '/ingestion-runs$')

// BReg leaves patch values open because they can target fields of different types.
const bregPatchValue = new RegExp(
  '^/paths/~1v1~1records~1' + record +
  '(?:~1\\{record_id\\}/patch/requestBody/content/application~1json-patch\\+json/schema/items' +
  '|:batch/post/requestBody/content/application~1json/schema/properties/items/items/oneOf/1/properties/patch/items)' +
  '/properties/value$',
  'u',
)

const bregPatchOperationValue = new RegExp(
  '^/paths/~1v1~1records~1' + record +
  '(?:~1\\{record_id\\}/patch/requestBody/content/application~1json-patch\\+json/schema/items' +
  '|(?::batch|~1ingestion-runs~1\\{run_id\\}~1chunks)/post/requestBody/content/application~1json/schema' +
    '/properties/items/items/oneOf/[01]/properties/patch/items)' +
  '/oneOf/[0-3]/properties/value$',
  'u',
)
const bregAsOfRoute = new RegExp('^/v1/records/' + record + ':as-of$', 'u')
// BReg actor-statement headers are omitted from generated TypeScript inputs because a statement is one validated value.
const bregOmittedHeaders = new Set([
  'registry-acting-for-actor',
  'registry-run-id',
  'registry-run-step',
  'registry-run-attempt',
])

const isJson = (media: string) => /(?:\/json|\+json)(?:;|$)/u.test(media)
const members = (value: Node | undefined): [string, any][] => Object.entries(value ?? {})
const identifier = (value: string) => value.replace(/[^a-zA-Z0-9_]/gu, '_')

// This server module uses the back-office bearer. Wallet exchanges use their own
// credentials, and discovery documents include tuple schemas this generator cannot validate.
const oid4vciOperations = new Set(['createCredentialOffer', 'createDraft13CredentialOffer'])

function selectOid4vciOperations(doc: Node): void {
  doc.paths = Object.fromEntries(members(doc.paths).flatMap(([path, item]) => {
    const operations = members(item).filter(([method, operation]) =>
      methods.has(method) && oid4vciOperations.has(operation.operationId))
    return operations.length ? [[path, { parameters: item.parameters, ...Object.fromEntries(operations) }]] : []
  }))
  const schemas = doc.components.schemas
  const used = new Set<string>()
  const visit = (node: unknown): void => {
    if (!node || typeof node !== 'object') return
    const ref = '$ref' in node ? node.$ref : undefined
    if (typeof ref === 'string' && ref.startsWith('#/components/schemas/')) {
      const name = unescape(ref.slice('#/components/schemas/'.length))
      if (!used.has(name)) {
        used.add(name)
        visit(schemas[name])
      }
    }
    for (const value of Object.values(node)) visit(value)
  }
  visit(doc.paths)
  doc.components.schemas = Object.fromEntries(members(schemas).filter(([name]) => used.has(name)))
}

interface Settings {
  breg?: boolean
  product?: string
  coreImport?: string
  schemaImport?: string
  allowUnconstrained?: readonly string[]
  /** Record the literal overload at the point where the BReg operation becomes a client method. */
  onAction?: (id: string, method: string, argument: number) => void
}

export function generate(source: string, settings: Settings = {}): string {
  const doc = JSON.parse(source) as Node
  if (!/^3\.[01]\.\d+$/u.test(doc.openapi)) fail('/openapi', 'expected OpenAPI 3.0 or 3.1')
  if (!doc.paths || typeof doc.paths !== 'object') fail('/paths', 'expected paths')
  const breg = settings.breg ?? members(doc.paths).some(([, item]) =>
    members(item).some(([, operation]) => operation?.['x-registry-recordType'] || operation?.['x-registry-action']))
  const product = breg ? 'breg' : settings.product
  const title = doc.info?.title
  if (title === 'Registry Evidence OID4VCI delivery API') selectOid4vciOperations(doc)
  const govstack = doc.paths?.['/v1/capabilities']?.get?.operationId === 'getCallerCapabilities'
    && members(doc.paths).some(([, item]) =>
      members(item).some(([, operation]) =>
        operation?.['x-govstack-digital-registries'] || operation?.['x-govstack-digital-registries-write']))
  let serverPrefix = ''
  if (doc.servers !== undefined) {
    if (!Array.isArray(doc.servers)) fail('/servers', 'expected servers array')
    const relativeUrls = doc.servers
      .map((entry: Node, index: number): readonly [unknown, string] => [entry?.url, child(child('/servers', String(index)), 'url')])
      .filter(([url]: readonly [unknown, string]) => typeof url === 'string' && url.startsWith('/')) as Array<readonly [string, string]>
    if (relativeUrls.length > 1) fail('/servers', 'multiple relative server paths are unsupported')
    if (relativeUrls.length === 1) {
      const [url, at] = relativeUrls[0]!
      const normalized = url.replace(/\/+$/u, '')
      if (normalized !== '' && (!/^\/(?!\/)[a-zA-Z0-9_./:-]+$/u.test(normalized)
          || normalized.includes('//') || normalized.split('/').some((part: string) => part === '.' || part === '..'))) {
        fail(at, 'unsupported server path prefix')
      }
      serverPrefix = normalized
    }
  }
  const allowed = new Set([
    ...(Object.hasOwn(unconstrained, title) ? unconstrained[title]! : []),
    ...(govstack ? ['/paths/~1v1~1capabilities/get/responses/200/content/application~1json/schema/properties/operations/items'] : []),
    ...settings.allowUnconstrained ?? [],
  ])
  const used = new Set<string>()
  const validationRoots = new Set<string>()
  const types = new Map<string, string>()
  const rules = new Map<string, Node | boolean>()
  const aliases = new Map<string, string>()
  const schemas = doc.components?.schemas ?? {}
  // Discovery publishes its exact emission inventory. Clients also accept future
  // problem types in that namespace, using the same compatibility rules as the Rust client.
  const discoveryProblems = title === 'Registry Discovery' && Array.isArray(schemas.Problem?.oneOf)
    ? schemas.Problem.oneOf.map(({ properties }: Node) =>
      [properties.type.const, { status: properties.status.const, code: properties.code.const }])
    : undefined
  for (const [name] of members(schemas)) {
    const pointer = '/components/schemas/' + escape(name)
    const alias = 'Schema_' + identifier(name)
    if ([...aliases.values()].includes(alias)) fail(pointer, 'colliding component name')
    aliases.set(pointer, alias)
  }
  function lookup(pointer: string): any {
    let value: any = doc
    for (const segment of pointer.split('/').slice(1)) {
      const key = unescape(segment)
      if (!value || !Object.hasOwn(value, key)) fail(pointer, 'missing reference')
      value = value[key]
    }
    return value
  }
  function reference(value: string, pointer: string): string {
    if (typeof value !== 'string' || !value.startsWith('#/')) return fail(pointer, 'only local references are supported')
    const target = value.slice(1)
    lookup(target)
    return target
  }
  function allowsBregPatchValue(pointer: string): boolean {
    if (bregPatchValue.test(pointer)) return true
    if (!bregPatchOperationValue.test(pointer)) return false
    const branchPointer = pointer.slice(0, -'/properties/value'.length)
    const batchEnd = branchPointer.indexOf('/properties/patch/items/')
    if (batchEnd !== -1) {
      const item = lookup(branchPointer.slice(0, batchEnd))
      if (item.properties?.operation?.const !== 'patch'
          || !Array.isArray(item.required) || !item.required.includes('operation')) return false
    }
    const branch = lookup(branchPointer)
    const operation = branch.properties?.op?.const
    return (operation === 'add' || operation === 'replace' || operation === 'test')
      && branch.properties?.path?.type === 'string'
      && Array.isArray(branch.required) && ['op', 'path', 'value'].every(name => branch.required.includes(name))
  }
  function audit(schema: Node | boolean, pointer: string): void {
    if (rules.has(pointer)) return
    if (schema === false) { rules.set(pointer, false); return }
    if (schema !== true && (!schema || Array.isArray(schema) || typeof schema !== 'object')) {
      return fail(pointer, 'expected schema object or boolean')
    }
    const keys = schema === true ? [] : Object.keys(schema)
    for (const key of keys) {
      if (!keywords.has(key) && !annotations.has(key) && !key.startsWith('x-')) {
        fail(child(pointer, key), 'unsupported schema keyword')
      }
    }
    if (!keys.some(key => keywords.has(key))) {
      if (!allowed.has(pointer) && !(breg && allowsBregPatchValue(pointer))) {
        fail(pointer, 'unconstrained schema is outside the reviewed allowlist')
      }
      used.add(pointer)
      rules.set(pointer, true)
      return
    }
    const node = schema as Node
    const rule: Node = Object.fromEntries(members(node).filter(([key]) => keywords.has(key) && key !== '$defs'))
    rules.set(pointer, rule)
    if (node.nullable === true) {
      if (!node.type || doc.openapi.startsWith('3.1')) fail(child(pointer, 'nullable'), 'unsupported nullable schema')
      rule.type = [node.type, 'null']
    }
    delete rule.nullable
    if (node.enum && (!Array.isArray(node.enum) || !node.enum.length)) fail(child(pointer, 'enum'), 'expected a non-empty enum')
    if (node['x-extensible-enum'] !== undefined && (!Array.isArray(node['x-extensible-enum']) || !node['x-extensible-enum'].length || !node['x-extensible-enum'].every((item: unknown) => typeof item === 'string'))) {
      fail(child(pointer, 'x-extensible-enum'), 'expected a non-empty string x-extensible-enum')
    }
    if (node.pattern !== undefined) {
      rule.pattern = unicodePattern(node.pattern, child(pointer, 'pattern'))
    }
    if (node.type && ![node.type].flat().every(type => ['array', 'object', 'number', 'integer', 'null', 'string', 'boolean'].includes(type))) {
      fail(child(pointer, 'type'), 'unsupported schema type')
    }
    if (node.$ref) {
      const target = reference(node.$ref, child(pointer, '$ref'))
      rule.$ref = target
      validationRoots.add(target)
      audit(lookup(target), target)
    }
    if (node.patternProperties && (title !== 'Registry Casework API' || !patternSites.has(pointer)
        || node.additionalProperties !== false || node.properties || Object.keys(node.patternProperties).length !== 1)) {
      fail(child(pointer, 'patternProperties'), 'unsupported pattern map')
    }
    if (node.additionalProperties && typeof node.additionalProperties === 'object' && node.properties) {
      fail(child(pointer, 'additionalProperties'), 'typed maps with named properties are unsupported')
    }
    for (const key of ['properties', 'patternProperties', '$defs']) {
      for (const [name, nested] of members(node[key])) {
        const at = child(child(pointer, key), name)
        if (key === 'patternProperties') unicodePattern(name, at)
        audit(nested, at)
      }
    }
    for (const key of ['items', 'propertyNames', 'not', 'if', 'then', 'else', 'additionalProperties']) {
      if (node[key] === undefined || key === 'additionalProperties' && typeof node[key] === 'boolean') continue
      audit(node[key], child(pointer, key))
    }
    for (const key of ['allOf', 'anyOf', 'oneOf', 'prefixItems']) {
      if (!Object.hasOwn(node, key)) continue
      if (!Array.isArray(node[key]) || !node[key].length) fail(child(pointer, key), 'expected non-empty schema array')
      node[key].forEach((entry: Node | boolean, index: number) => audit(entry, child(child(pointer, key), String(index))))
    }
  }

  function literal(value: any): string {
    if (Array.isArray(value)) return '[' + value.map(literal).join(', ') + ']'
    if (value && typeof value === 'object') return '{ ' + members(value).map(([key, entry]) =>
      quote(key) + ': ' + literal(entry)).join('; ') + ' }'
    return quote(value)
  }

  function shape(schema: Node | boolean, pointer: string, inherited?: Node, assertion = false): string {
    audit(schema, pointer)
    if (rules.get(pointer) === true) return 'JsonValue'
    if (schema === false) return 'never'
    const node = schema as Node
    const parts: string[] = []
    const pick = (key: string, value: Node | boolean) => shape(value, child(pointer, key))
    if (node.$ref) {
      const target = reference(node.$ref, child(pointer, '$ref'))
      const name = aliases.get(target)
      parts.push(name ?? shape(lookup(target), target))
    }
    if (Object.hasOwn(node, 'const')) parts.push(literal(node.const))
    if (node.enum) parts.push('(' + node.enum.map(literal).join(' | ') + ')')
    for (const key of ['anyOf', 'oneOf', 'allOf']) {
      if (node[key]) {
        const alternatives = node[key].flatMap((entry: Node, index: number) => {
          if (entry.if !== undefined) return []
          return [shape(entry, child(child(pointer, key), String(index)), node, key === 'allOf' || assertion)]
        })
        if (alternatives.length) parts.push('(' + alternatives.join(key === 'allOf' ? ' & ' : ' | ') + ')')
      }
    }
    const oneType = (type: string): string => {
      if (type === 'array') {
        if (node.prefixItems) {
          const min = typeof node.minItems === 'number' ? node.minItems : 0
          const prefix = node.prefixItems.map((entry: Node | boolean, index: number) =>
            shape(entry, child(child(pointer, 'prefixItems'), String(index))))
          if (node.items === false) {
            return '[' + prefix.map((item: string, index: number) => item + (index < min ? '' : '?')).join(', ') + ']'
          }
          if (node.items === undefined) return fail(child(pointer, 'items'), 'untyped array')
          const rest = pick('items', node.items)
          if (min >= prefix.length) return '[' + [...prefix, '...Array<' + rest + '>'].join(', ') + ']'
          const variants: string[] = []
          for (let length = min; length < prefix.length; length++) variants.push('[' + prefix.slice(0, length).join(', ') + ']')
          variants.push('[' + [...prefix, '...Array<' + rest + '>'].join(', ') + ']')
          return '(' + variants.join(' | ') + ')'
        }
        if (node.items === undefined) {
          const itemsAt = child(pointer, 'items')
          if (allowed.has(itemsAt)) {
            used.add(itemsAt)
            return 'Array<JsonValue>'
          }
          return fail(itemsAt, 'untyped array')
        }
        return 'Array<' + pick('items', node.items) + '>'
      }
      if (type !== 'object') {
        if (type === 'string' && !node.enum && Array.isArray(node['x-extensible-enum'])) {
          return '(' + node['x-extensible-enum'].map(literal).join(' | ') + ' | (string & {}))'
        }
        return type === 'integer' ? 'number' : type
      }
      const body = members(node.properties).map(([key, val]) => {
        const memberPointer = child(child(pointer, 'properties'), key)
        let rendered = shape(val, memberPointer, inherited?.properties?.[key], assertion)
        if (val.not?.const !== undefined) {
          const base = inherited?.properties?.[key]
          if (base) rendered = 'Exclude<' + rendered + ', ' + literal(val.not.const) + '>'
        }
        return quote(key) + (node.required?.includes(key) ? '' : '?') + ': ' + rendered
      })
      for (const key of node.required ?? []) {
        if (Object.hasOwn(node.properties ?? {}, key)) continue
        // A partial schema can require a member declared by its enclosing intersection.
        body.push(quote(key) + ': {} | null')
      }
      if (!body.length) {
        if (node.patternProperties) {
          const [pattern, rule] = members(node.patternProperties)[0]!
          return 'Record<string, ' + shape(rule, child(child(pointer, 'patternProperties'), pattern)) + '>'
        }
        if (node.additionalProperties && typeof node.additionalProperties === 'object') {
          return 'Record<string, ' + pick('additionalProperties', node.additionalProperties) + '>'
        }
        if (node.additionalProperties === false) return 'Record<string, never>'
        return 'Record<string, JsonValue>'
      }
      return '{ ' + body.join('; ') + ' }'
    }
    const declared = node.type ?? (node.properties || node.required || node.additionalProperties !== undefined ? 'object' : undefined)
    if (declared) {
      const variants = [declared].flat().map(oneType)
      if (node.nullable === true) variants.push('null')
      parts.push('(' + variants.join(' | ') + ')')
    }
    // A finite discriminator permits precise, correlated branches. Other assertions
    // remain in the emitted validator alongside the structural type.
    const selectors = (node.allOf ?? []).filter((entry: Node) => entry.if?.properties)
    for (const [key, property] of members(node.properties)) {
      if (!node.required?.includes(key) || !Array.isArray(property.enum)) continue
      const branches = selectors.filter((entry: Node) => Object.keys(entry.if.properties).length === 1
        && Object.hasOwn(entry.if.properties, key))
      if (!branches.length) continue
      const cases = property.enum.map((value: any) => {
        const constraints = ['{ ' + quote(key) + ': ' + literal(value) + ' }']
        for (const entry of branches) {
          const predicate = entry.if.properties[key]
          const matches = (test: Node): boolean => Object.hasOwn(test, 'const') ? test.const === value
            : test.enum ? test.enum.includes(value) : test.not ? !matches(test.not) : false
          const branch = matches(predicate) ? entry.then : entry.else
          if (!branch) continue
          const index = node.allOf.indexOf(entry)
          const branchPath = child(child(child(pointer, 'allOf'), String(index)), branch === entry.then ? 'then' : 'else')
          if (branch.not?.required && !branch.properties && !branch.required) {
            constraints.push('{ ' + branch.not.required.map((name: string) => quote(name) + '?: never').join('; ') + ' }')
          } else {
            constraints.push(shape(branch, branchPath, node, true))
          }
        }
        return '(' + constraints.join(' & ') + ')'
      })
      parts.push('(' + cases.join(' | ') + ')')
    }
    if (parts.length) return parts.join(' & ')
    if (inherited && (inherited.type || inherited.$ref)) return shape(inherited, pointer + '/@inherited')
    // Assertion-only fragments narrow their enclosing type at runtime.
    if (assertion) return '{} | null'
    return fail(pointer, 'untyped schema')
  }
  for (const [pointer, name] of aliases) types.set(name, shape(lookup(pointer), pointer))
  if (title === 'Registry Casework API') {
    const pointer = '/components/schemas/TaskTemplate'
    const template = lookup(pointer)
    const deferred = template.allOf?.find((branch: Node) =>
      branch.if?.properties?.authorizationMode?.const === 'deferred'
        && branch.then?.properties?.bounds?.properties?.type?.not?.const === 'evidence')
    if (!deferred) fail(pointer, 'expected declared deferred authorization bound')
    const type = types.get('Schema_TaskTemplate')
    types.set('Schema_TaskTemplate', '(' + type + ') & (' +
      '{ authorizationMode: "deferred"; bounds: Exclude<Schema_TaskGrantBounds, { type: "evidence" }> } | ' +
      '{ authorizationMode?: "immediate" })')
  }

  const opTypes: string[] = []
  const conditionalAnswers: string[] = []
  const definitions: Node = Object.create(null)
  const pageMethods: string[] = []
  const pageNames = new Set<string>()
  let checksJsonMedia = false
  const listTypes: string[] = []
  const listRowTypes: string[] = []
  const listRules: Node = Object.create(null)
  const readTypes: string[] = []
  const readRows: string[] = []
  const readRoutes: Node = Object.create(null)
  const reviewedActions = new Set<string>()
  const invoke: { id: string; operation: string; body: string; keys: string[]; profile: string; attachments: boolean }[] = []
  const actionReceipts: [string, string[]][] = []
  const actionInputs: Record<string, Node> = {}
  const availability: { id: string; operation: string; profile: string; targets: { name: string; input: string }[] }[] = []
  const accessProfiles = new Set<string>()
  const availabilityReasons = new Set<string>()
  const proposalActions: { id: string; operation: string; slots: string[] }[] = []
  const conditions: { id: string; operation: string; body: string; profile: string; result: string }[] = []
  const seen = new Set<string>()
  function deref(value: Node, pointer: string): Node {
    if (!value.$ref) return value
    return lookup(reference(value.$ref, child(pointer, '$ref')))
  }
  function describe(value: Node | boolean, pointer: string): string {
    return shape(value, pointer)
  }

  function assertRequestSchema(schema: Node | boolean, pointer: string, seen = new Set<string>()): void {
    if (typeof schema === 'boolean' || seen.has(pointer)) return
    seen.add(pointer)
    if (schema.$ref) {
      const target = reference(schema.$ref, child(pointer, '$ref'))
      assertRequestSchema(lookup(target), target, seen)
    }
    for (const [key, property] of members(schema.properties)) {
      const at = child(child(pointer, 'properties'), key)
      if (schema.required?.includes(key) && deref(property, at).readOnly === true) {
        fail(at, 'required readOnly property on a request')
      }
      assertRequestSchema(property, at, seen)
    }
    for (const key of ['items', 'additionalProperties', 'if', 'then', 'else', 'not']) {
      if (schema[key] !== undefined) assertRequestSchema(schema[key], child(pointer, key), seen)
    }
    for (const [key, nested] of members(schema.patternProperties)) {
      assertRequestSchema(nested, child(child(pointer, 'patternProperties'), key), seen)
    }
    for (const key of ['allOf', 'anyOf', 'oneOf', 'prefixItems']) {
      schema[key]?.forEach((entry: Node | boolean, index: number) =>
        assertRequestSchema(entry, child(child(pointer, key), String(index)), seen))
    }
  }
  function objectQuery(schema: Node | boolean, pointer: string, seen = new Set<string>()): boolean {
    if (typeof schema === 'boolean' || seen.has(pointer)) return false
    seen.add(pointer)
    if (schema.$ref) {
      const target = reference(schema.$ref, child(pointer, '$ref'))
      if (objectQuery(lookup(target), target, seen)) return true
    }
    if ([schema.type].flat().includes('object') || schema.properties || schema.additionalProperties !== undefined
        || schema.const && typeof schema.const === 'object' && !Array.isArray(schema.const)
        || schema.enum?.some((entry: unknown) => entry && typeof entry === 'object' && !Array.isArray(entry))) return true
    if (schema.items && objectQuery(schema.items, child(pointer, 'items'), seen)) return true
    return ['allOf', 'oneOf', 'anyOf', 'prefixItems'].some(key => schema[key]?.some((entry: Node | boolean, index: number) =>
      objectQuery(entry, child(child(pointer, key), String(index)), seen)))
  }

  const securitySchemes: Node = doc.components?.securitySchemes ?? {}
  // An operation every one of whose security alternatives is a Standard Webhooks signature.
  function signatureOnly(operation: Node): boolean {
    const requirements = operation.security ?? doc.security
    return Array.isArray(requirements) && requirements.length > 0 && requirements.every((requirement: Node) => {
      const names = Object.keys(requirement ?? {})
      return names.length > 0 && names.every(name => {
        const scheme = Object.hasOwn(securitySchemes, name) ? securitySchemes[name] : undefined
        return scheme?.type === 'apiKey' && scheme.in === 'header' && String(scheme.name).toLowerCase() === 'webhook-signature'
      })
    })
  }
  const listedReceipts = new Set(Object.hasOwn(receiptLookups, title) ? receiptLookups[title] : [])
  const seenReceipts = new Set<string>()

  for (const [path, item] of members(doc.paths)) {
    const pathPointer = child('/paths', path)
    const bregProbe = breg && bregProbePaths.has(path)
    const bregMetadata = breg && bregMetadataPaths.has(path)
    const bregExcludedGis = breg && bregExcludedGisPaths.has(path)
    if (breg && !bregRoute.test(path) && !bregProbe && !bregMetadata && !bregExcludedGis) {
      fail(pathPointer, 'outside BReg route scheme')
    }
    if (!/^\/(?!\/)[a-zA-Z0-9_./{}:-]+$/u.test(path)) fail(pathPointer, 'unsupported path template')
    for (const [method, operation] of members(item)) {
      if (!methods.has(method)) continue
      const pointer = child(pathPointer, method)
      if (bregProbe && method !== 'get' && method !== 'head') fail(pointer, 'unsupported BReg probe method')
      if (bregMetadata && method !== 'get') fail(pointer, 'unsupported BReg metadata method')
      if (bregExcludedGis) {
        if (method !== 'get') fail(pointer, 'unsupported BReg GIS method')
        continue
      }
      // OpenAPI permits an omitted operationId. Derive a stable name from the verb
      // and template, using the same collision check as explicit identifiers.
      const fallbackId = () => method + path.replace(/\{([^}]+)\}/gu, '/by/$1')
        .split(/[^a-zA-Z0-9]+/u).filter(Boolean).map(word => word[0]!.toUpperCase() + word.slice(1)).join('')
      const id = operation.operationId === undefined ? fallbackId() : operation.operationId
      if (typeof id !== 'string' || seen.has(id)) fail(child(pointer, 'operationId'), 'expected unique operation id')
      seen.add(id)
      const inputs: string[] = ['CallOptions']
      const profiles = operation['x-registry-accessProfiles'] as string[] | undefined
        ?? (typeof operation['x-registry-accessProfile'] === 'string' ? [operation['x-registry-accessProfile']] : undefined)
      if (breg) for (const name of profiles ?? []) accessProfiles.add(name)
      const profile = profiles?.length ? profiles.map(value => quote(value)).join(' | ') : 'never'
      const parameterMap = new Map<string, { value: Node; pointer: string }>()
      const receiptLookup = listedReceipts.has(method + ' ' + path)
      for (const [base, list] of [[pathPointer, item.parameters ?? []], [pointer, operation.parameters ?? []]] as const) {
        list.forEach((entry: Node, index: number) => {
          const at = child(child(base, 'parameters'), String(index))
          const value = deref(entry, at)
          const name = String(value.name).toLowerCase()
          if (value.in === 'cookie') fail(at, 'cookie parameters are unsupported')
          if (value.in === 'header' && ['authorization', 'cookie'].includes(name)) fail(at, 'transport owns this header')
          if (value.in === 'header' && name === 'idempotency-key' &&
              ((!receiptLookup && !['post', 'put', 'patch', 'delete'].includes(method)) ||
                value.schema?.type !== 'string' || value.schema.const !== undefined || value.schema.enum !== undefined)) {
            fail(at, 'unsupported Idempotency-Key declaration')
          }
          if (value.in === 'query' && value.schema && objectQuery(value.schema, child(at, 'schema'))) {
            fail(at, 'object query parameters are unsupported')
          }
          parameterMap.set(value.in + ':' + value.name, { value, pointer: at })
        })
      }
      const exclusiveAsOf = breg && method === 'get' && bregAsOfRoute.test(path)
        && parameterMap.has('query:asOf') && parameterMap.has('query:cursor')
      const args: Node = {}
      let requiredOptions = false
      for (const [location, group] of [['path', 'path'], ['query', 'query'], ['header', 'headers']] as const) {
        const fields: string[] = []
        const continuationFields: string[] = []
        const asOfQuery = exclusiveAsOf && location === 'query'
        let required = false
        for (const { value, pointer: at } of parameterMap.values()) {
          if (value.in !== location) continue
          const headerName = location === 'header' ? value.name.toLowerCase() : undefined
          if (headerName === 'idempotency-key') {
            audit(value.schema, child(at, 'schema'))
            continue
          }
          if (value.style && value.style !== (location === 'query' ? 'form' : 'simple')) {
            fail(at, 'unsupported parameter serialization')
          }
          const declaredType = describe(value.schema, child(at, 'schema'))
          if (breg && headerName !== undefined && bregOmittedHeaders.has(headerName)) continue
          const profileType = breg && value.name === 'accessProfile' && profiles?.length ? profile : undefined
          const field = quote(value.name)
          const type = profileType ?? declaredType
          const requiredParameter = (asOfQuery && value.name === 'asOf') ||
            (value.required === true
              && !(location === 'query' && value.name === 'accessProfile')
              && !(breg && headerName === 'registry-acting-for'))
          fields.push(asOfQuery && value.name === 'cursor' ? field + '?: never'
            : field + (requiredParameter ? '' : '?') + ': ' + type)
          if (asOfQuery) continuationFields.push(value.name === 'cursor' ? field + ': ' + type
            : field + '?: ' + (value.name === 'accessProfile' ? type : 'never'))
          required ||= requiredParameter
        }
        if (fields.length) {
          args[group] = '{ ' + fields.join('; ') + ' }'
          if (asOfQuery) args[group] += ' | { ' + continuationFields.join('; ') + ' }'
          inputs.push('{ ' + group + (required ? '' : '?') + ': ' + args[group] + ' }')
          requiredOptions ||= required
        }
      }
      const definition: Node = { method: method.toUpperCase(), path: serverPrefix + path, responses: {} }
      if (parameterMap.has('query:accessProfile')) definition.accessProfileParameter = true
      if (parameterMap.get('query:accessProfile')?.value.required === true) definition.accessProfileRequired = true
      const proposalIds = breg && path === '/v1/proposals' && parameterMap.get('query:id')
      if (proposalIds && proposalIds.value.schema?.minItems > 0) definition.nonEmptyQuery = ['id']
      const commaQuery = [...parameterMap.values()].filter(({ value }) =>
        value.in === 'query' && value.explode === false && value.schema?.type === 'array').map(({ value }) => value.name)
      if (commaQuery.length) definition.commaQuery = commaQuery
      const adapterReadOnly = operation['x-registry-adapter-readOnly']
      if (adapterReadOnly !== undefined) {
        if (typeof adapterReadOnly !== 'boolean') {
          fail(child(pointer, 'x-registry-adapter-readOnly'), 'expected a boolean')
        }
        if (adapterReadOnly && method !== 'post') {
          fail(child(pointer, 'x-registry-adapter-readOnly'), 'only POST operations may declare x-registry-adapter-readOnly: true')
        }
      }
      const headerKey = [...parameterMap.values()].find(({ value }) =>
        value.in === 'header' && value.name.toLowerCase() === 'idempotency-key')
      const batchGet = breg && method === 'post' && bregBatchGet.test(path) && operation['x-registry-operation'] === 'get_many'
      const mandateCheck = breg && method === 'post' && path === '/v1/mandate-checks'
      if (receiptLookup) {
        if (headerKey?.value.required !== true) fail(pointer, 'listed receipt lookup does not require Idempotency-Key')
        seenReceipts.add(method + ' ' + path)
      } else if (headerKey && (adapterReadOnly === true || batchGet || mandateCheck
          || looksLikeRead(id, path, operation))) {
        fail(pointer, 'keyed read is not a listed receipt lookup')
      }
      definition.keyed = Boolean(headerKey)
      if (typeof headerKey?.value.schema?.pattern === 'string'
          && headerKey.value.schema.pattern.startsWith('^"') && headerKey.value.schema.pattern.endsWith('"$')) {
        definition.quotedIdempotencyKey = true
      }
      if (signatureOnly(operation)) definition.signed = true
      // Honor anonymous routes on documents that declare a default security policy.
      // The wallet verifier declares bearer authority only on its protected routes.
      // BReg documents declare security per operation with no root default, so explicit
      // empty security on operational probes marks them anonymous.
      const defaultSecurity = doc.security ?? (title === 'Registry Evidence OpenID4VP verifier API' ? [] : undefined)
      const security = operation.security ?? defaultSecurity
      const publicBregProbe = bregProbe && Array.isArray(operation.security) && operation.security.length === 0
      if ((defaultSecurity !== undefined && Array.isArray(security) && security.length === 0) || publicBregProbe) {
        definition.anonymous = true
      }
      const settlement = Object.hasOwn(keySettlements, title) && keySettlements[title]!.includes(method + ' ' + path)
      if (settlement && headerKey?.value.required !== true) fail(pointer, 'listed settlement does not require Idempotency-Key')
      if (headerKey && (receiptLookup || settlement)) {
        inputs.push('{ idempotencyKey: string }')
        requiredOptions = true
        definition.requiresExistingKey = true
      }
      const govstackCapability = operation['x-govstack-digital-registries']?.capability
      const safePost = /^(target-conditions|availability)$/u.test(operation['x-registry-routeKind'] ?? '')
        || batchGet || mandateCheck || breg && operation['x-registry-operation'] === 'lookup'
        || govstackCapability === 'lookup' || govstackCapability === 'search'
        || adapterReadOnly === true
        || /^(checkDocument|createEvidence|createEvidenceRequestBatch|getTaskAssertion|preview\w+)$/u.test(id)
        || title === 'Registry Discovery' && path === '/v1/evidence-types/resolve'
        || receiptLookup
      definition.mutating = method !== 'get' && !(bregProbe && method === 'head') && !(method === 'post' && safePost)
      if (title === 'Registry Notifications API') definition.notifications = true
      let requestType = ''
      let availabilityRequest: { schema: Node; pointer: string } | undefined
      let hasAttachments = false
      if (operation.requestBody) {
        const bodyPointer = child(pointer, 'requestBody')
        const request = deref(operation.requestBody, bodyPointer)
        const variants: string[] = []
        definition.requestMediaTypes = Object.keys(request.content)
        for (const [media, spec] of members(request.content)) {
          const at = child(child(child(bodyPointer, 'content'), media), 'schema')
          requestType = describe(spec.schema, at)
          assertRequestSchema(spec.schema, at)
          if (breg && operation['x-registry-routeKind'] === 'availability' && isJson(media)) {
            availabilityRequest = { schema: deref(spec.schema, at), pointer: spec.schema.$ref?.slice(1) ?? at }
          }
          // Include command-only Actions so an unsupported receipt cannot become a new write.
          const immediateAction = breg && operation['x-registry-routeKind'] === 'invoke'
            && operation['x-registry-operation'] === 'invoke' && isJson(media)
          if (immediateAction && !spec.schema.oneOf) actionReceipts.push([id, []])
          if (immediateAction && spec.schema.oneOf) {
            const branches: Node[] = spec.schema.oneOf
            const index = branches.findIndex(branch => branch.$ref)
            const command = branches[index] ?? fail(at, 'receipt lookup needs an Action command reference')
            const fields = branches.filter(branch => branch !== command).map(wrapper => {
              const names = Object.keys(wrapper.properties ?? {})
              const field = names[0] ?? ''
              if (names.length !== 1 || !actionReceiptFields.includes(field)
                  || wrapper.properties[field]?.$ref !== command.$ref || wrapper.additionalProperties !== false
                  || wrapper.required?.length !== 1 || wrapper.required[0] !== field) {
                fail(at, 'receipt lookup must wrap the Action command')
              }
              return field
            })
            if (!fields.includes('lookupReceipt') || new Set(fields).size !== fields.length) {
              fail(at, 'expected one wrapper for each supported receipt operation')
            }
            if (headerKey?.value.required !== true) fail(at, 'receipt lookup needs a required Idempotency-Key')
            requestType = describe(command, child(child(at, 'oneOf'), String(index)))
            const excluded = (except?: string) => fields.filter(field => field !== except).map(field => field + '?: never').join('; ')
            variants.push('{ body: ' + requestType + ' & { ' + excluded() + ' } }')
            for (const field of fields) {
              const other = excluded(field)
              variants.push('{ body: { ' + field + ': ' + requestType + '; input?: never' +
                (other ? '; ' + other : '') + ' }; idempotencyKey: string }')
            }
            actionReceipts.push([id, fields])
            definition.requestMediaType = media
            continue
          }
          hasAttachments ||= Boolean(deref(spec.schema, at).properties?.attachments)
          if (!isJson(media)) requestType = media === 'application/x-www-form-urlencoded' ? 'string' : 'Uint8Array | Blob | string'
          if (definition.signed) requestType = 'Uint8Array'
          if (media === '*/*') {
            variants.push('{ body: ' + requestType + '; contentType: string }')
            definition.requestMediaType = media
          } else if (Object.keys(request.content).length > 1) {
            variants.push('{ body: ' + requestType + '; contentType: ' + quote(media) + ' }')
            definition.requestMediaType ??= media
          } else {
            definition.requestMediaType = media
            variants.push('{ body' + (request.required ? '' : '?') + ': ' + requestType + ' }')
          }
        }
        if (!variants.length) fail(bodyPointer, 'request requires declared media')
        inputs.push('(' + variants.join(' | ') + ')')
        requiredOptions ||= request.required === true
      }
      const resultTypes = new Set<string>()
      const responseMedia = new Set<string>()
      const answerTypes = new Map<string, Set<string>>()
      let page: { items: string; cursor: string; itemType: string; notFoundType?: string } | undefined
      for (const [status, rawResponse] of members(operation.responses)) {
        const at = child(child(pointer, 'responses'), status)
        const response = deref(rawResponse, at)
        const success = /^2[0-9]{2}$/u.test(status) || status === '304'
        const variants: Node[] = []
        const statusTypes = new Set<string>()
        const content = status === '304' ? [] : members(response.content)
        if (bregProbe && method === 'head' && content.length) fail(child(at, 'content'), 'HEAD probe response must be empty')
        if ('x-registry-empty-answer' in response && status !== '404' && status !== '410') {
          fail(at, 'x-registry-empty-answer requires status 404 or 410')
        }
        if (response['x-registry-empty-answer'] === true) {
          definition.emptyRefusals ??= []
          definition.emptyRefusals.push(Number(status))
        }
        if (success && !content.length) {
          variants.push({ mode: 'empty' })
          statusTypes.add('undefined')
        }
        for (const [media, spec] of content) {
          const schemaAt = child(child(child(at, 'content'), media), 'schema')
          if (!success) {
            if (spec.schema !== undefined) {
              audit(spec.schema, schemaAt)
              if (media === 'application/problem+json' && !discoveryProblems) validationRoots.add(schemaAt)
              if (media === 'application/json' && (
                spec.schema.$ref === '#/components/schemas/OAuthError'
                || spec.schema.$ref === '#/components/schemas/OAuthRateLimit'
              )) {
                validationRoots.add(schemaAt)
                definition.oauthErrors ??= {}
                definition.oauthErrors[status] = schemaAt
              }
            }
            continue
          }
          const type = describe(spec.schema, schemaAt)
          let mode: string
          if (isJson(media)) {
            mode = 'json'
            validationRoots.add(schemaAt)
          }
          else if (media === 'text/plain' || media === 'application/dc+sd-jwt' || media.endsWith('+jwt')
            || (breg && method === 'get' && path.startsWith('/v1/statistics/') && media === 'text/csv')) mode = 'text'
          else if (media === '*/*' || media === 'application/octet-stream' || media === 'application/pdf') mode = 'binary'
          else mode = fail(schemaAt, 'unsupported success media')
          responseMedia.add(media)
          variants.push({ mediaType: media, mode, rule: mode === 'json' ? schemaAt : undefined })
          statusTypes.add(mode === 'json' ? type : (mode === 'binary' ? 'WireBytes' : 'WireText') +
            (media === '*/*' ? '' : '<' + quote(media) + '>'))
          if (media !== 'application/json' || status !== '200') continue
          const schema = deref(spec.schema, schemaAt)
          const props = schema.properties ?? {}
          if (breg && operation['x-registry-routeKind'] === 'availability') {
            for (const variant of props.availability?.oneOf ?? []) {
              const schema = variant.properties?.reason
              for (const reason of schema?.enum ?? [schema?.const]) {
                if (typeof reason === 'string') availabilityReasons.add(reason)
              }
            }
          }
          const items = props.items ? 'items' : props.runs ? 'runs' : undefined
          const cursor = props.pageInfo?.properties?.nextCursor ? 'pageInfo.nextCursor' : props.nextCursor ? 'nextCursor' : undefined
          if (items && cursor && props[items].items) {
            const root = spec.schema.$ref ? spec.schema.$ref.slice(1) : schemaAt
            page = { items, cursor, itemType: describe(props[items].items, child(child(child(root, 'properties'), items), 'items')) }
            if (breg && path === '/v1/proposals' && props.notFound) {
              page.notFoundType = describe(props.notFound, child(child(root, 'properties'), 'notFound'))
            }
          }
        }
        if (success) {
          definition.responses[status] = variants
          answerTypes.set(status, statusTypes)
        }
        if (success) for (const type of statusTypes) resultTypes.add(type)
        if (!discoveryProblems && (Number(status) >= 400 || status === 'default') && content.some(([media, spec]) => media === 'application/problem+json' && spec.schema !== undefined)) {
          definition.problems ??= {}
          definition.problems[status] = child(child(child(at, 'content'), 'application/problem+json'), 'schema')
          for (const [name, header] of members(response.headers)) {
            if (name.toLowerCase() === 'traceparent' && deref(header, child(child(at, 'headers'), name)).required === true) {
              definition.tracedProblems ??= []
              definition.tracedProblems.push(status)
              break
            }
          }
        }
      }
      if (answerTypes.has('304')) {
        const union = [...answerTypes].map(([status, types]) =>
          '(Answer<' + [...types].join(' | ') + '> & { status: ' + status + ' })')
        conditionalAnswers.push('  ' + quote(id) + ': ' + union.join(' | '))
      }
      if (!resultTypes.size) fail(child(pointer, 'responses'), 'missing success response')
      if (responseMedia.size) inputs.push('{ accept?: ' + [...new Set([...responseMedia, '*/*'])].map(value => quote(value)).join(' | ') + ' }')
      definitions[id] = definition
      const result = [...resultTypes].join(' | ')
      opTypes.push('  ' + quote(id) + ': { input: ' + inputs.join(' & ') + '; required: ' +
        String(requiredOptions) + '; output: ' + result + ' }')
      const cursorName = parameterMap.has('query:$skiptoken') ? '$skiptoken' : parameterMap.has('query:cursor') ? 'cursor' : undefined
      const limitAndCursor = cursorName === 'cursor' && parameterMap.has('query:limit')
      if (page && cursorName && !definition.mutating) {
        const name = identifier(id) + 'Page'
        if (pageNames.has(name)) fail(child(pointer, 'operationId'), 'colliding page method')
        pageNames.add(name)
        const mixedPage = responseMedia.size > 1
        if (mixedPage) checksJsonMedia = true
        const operationInput = 'Operations[' + quote(id) + ']["input"]'
        const pageInput = mixedPage ? 'Omit<' + operationInput + ', "accept">' : operationInput
        const rest = 'options: ' + pageInput + (requiredOptions ? '' : ' = {}') + ', cursor?: string'
        // Record and external-view cursors carry the query. Ingestion cursors carry only
        // the run ID, so ingestion continuations also send the selection and page size.
        const cursorOnly = cursorName === '$skiptoken'
          || (breg && ((path.startsWith('/v1/records/') && !bregIngestionRunList.test(path))
            || path.startsWith('/v1/external-views/')))
        const query = !cursorOnly ? '{ ...options.query, cursor }'
          : '{ ' + (parameterMap.has('query:accessProfile') ? 'accessProfile: options.query?.accessProfile, ' : '') +
            quote(cursorName) + ': cursor }'
        const extraPageType = page.notFoundType ? ' & { notFound?: ' + page.notFoundType + ' }' : ''
        const extraPageValue = page.notFoundType ? ', ...(data.notFound === undefined ? {} : { notFound: data.notFound })' : ''
        const pageAccept = mixedPage ? 'accept: "application/json", ' : ''
        // A route can also return GeoJSON or another representation. Paging is
        // defined by the JSON page schema, while call() keeps every representation.
        const [cursorContainer, cursorField] = page.cursor.includes('.')
          ? page.cursor.split('.', 2) as [string, string] : [undefined, page.cursor]
        const cursorContainerCheck = cursorContainer
          ? ' || !(' + quote(cursorContainer) + ' in data) || !data.' + cursorContainer +
            ' || typeof data.' + cursorContainer + ' !== "object"'
          : ''
        const cursorValue = cursorContainer
          ? quote(cursorField) + ' in data.' + cursorContainer + ' ? data.' + cursorContainer + '.' + cursorField + ' : undefined'
          : quote(cursorField) + ' in data ? data.' + cursorField + ' : undefined'
        const checkPage = mixedPage
          ? '    if (!receivedJson(headers) || !data || typeof data !== "object" || !(' +
            quote(page.items) + ' in data) || !Array.isArray(data.' + page.items + ')' + cursorContainerCheck + ') {\n' +
            '      throw new TypeError("Expected an application/json page")\n    }\n' +
            '    const nextCursor = ' + cursorValue + '\n' +
            '    if (nextCursor !== undefined && nextCursor !== null && typeof nextCursor !== "string") {\n' +
            '      throw new TypeError("Expected an application/json page")\n    }\n'
          : ''
        const nextCursor = mixedPage ? 'nextCursor' : 'data.' + page.cursor
        const answer = mixedPage ? '{ data, headers }' : '{ data }'
        pageMethods.push('  async ' + name + '(' + rest + '): Promise<Page<' + page.itemType + '>' + extraPageType + '> {\n' +
          '    const ' + answer + ' = await this.call(' + quote(id) + ', { ...options, ' + pageAccept +
          'query: cursor === undefined ? options.query : ' + query + ' })\n' + checkPage +
          '    return { items: data.' + page.items + ', nextCursor: ' + nextCursor + ' ?? null' + extraPageValue + ' }\n  }')
      }
      const recordType = operation['x-registry-recordType']
      const listProfiles = breg && typeof recordType === 'string' && id === 'records.' + recordType + '.list'
        && operation['x-registry-operation'] === 'list'
        && (operation['x-registry-queryKind'] ?? 'list') === 'list' ? queryProfiles(operation, pointer) : undefined
      if (listProfiles) {
        const listShape = page && page.items === 'items' && page.cursor === 'pageInfo.nextCursor'
          && (cursorName === '$skiptoken' || limitAndCursor) && !definition.mutating
          ? page : fail(pointer, 'query profiles on an operation without a BReg list page')
        const profileParameter = parameterMap.get('query:accessProfile')?.value
        if (!profileParameter && listProfiles.length > 1) fail(pointer, 'several query profiles need an accessProfile parameter')
        const requiresAccessProfile = profileParameter?.required === true
        const row = 'ListRows[' + quote(recordType) + ']'
        const sizeOption = limitAndCursor ? 'limit' : 'top'
        const cursorOption = limitAndCursor ? 'cursor' : 'after'
        const value = (property: string) => 'FieldValue<' + row + ', ' + quote(property) + '>'
        const alternatives = listProfiles.map(entry => {
          const filters = entry.filterable.map(filter => quote(filter.property) + '?: Filter<' + value(filter.property) + ', ' +
            filter.operators.map(operator => quote(operator)).join(' | ') + '>')
          const optional = filters.length ? '{ ' + filters.join('; ') + ' }' : 'never'
          const where = entry.requiredFilters
            ? 'where: (' + entry.requiredFilters.map(alternative => '{ ' + alternative.fields.map(property =>
              quote(property) + ': ' + value(property)).join('; ') + ' }').join(' | ') + ') & ' + optional
            : 'where?: ' + optional
          const order = entry.sortable.flatMap(sort => sort.directions.map(direction =>
            quote(direction === 'asc' ? sort.property : sort.property + ' desc')))
          const fields = [
            profileParameter ? 'accessProfile?: ' + quote(entry.profile) : 'accessProfile?: never',
            where,
            'orderBy?: ' + (order.length ? order.join(' | ') : 'never'),
            'select?: ' + (entry.selectable.length ? 'ReadonlyArray<' + entry.selectable.map(name => quote(name)).join(' | ') + '>' : 'never'),
            'count?: ' + (entry.allowCount ? 'boolean' : 'never'),
            sizeOption + '?: number',
          ]
          const first = fields.join('; ') + '; ' + cursorOption + '?: never'
          const next = fields[0] + '; ' + cursorOption + ': string; where?: never; orderBy?: never; select?: never; count?: never; ' + sizeOption + '?: never'
          return '(CallOptions & { ' + first + ' }) | (CallOptions & { ' + next + ' })'
        })
        listTypes.push('  ' + quote(recordType) + ': ' + alternatives.join(' | '))
        listRowTypes.push('  ' + quote(recordType) + ': ' + listShape.itemType)
        const acceptJson = responseMedia.size > 1
        if (acceptJson) checksJsonMedia = true
        listRules[recordType] = {
          operation: id, requiresAccessProfile,
          accessProfileParameter: Boolean(profileParameter),
          ...(acceptJson ? { acceptJson: true } : {}),
          ...(limitAndCursor ? { paginationParameters: { size: 'limit', cursor: 'cursor' } } : {}),
          recordProperties: [...new Set(listProfiles.flatMap(entry => [
            ...entry.selectable, ...entry.filterable.map(filter => filter.property), ...entry.sortable.map(sort => sort.property),
          ]))].sort(),
          profiles: Object.fromEntries(listProfiles.map(entry => [entry.profile, {
            maximumPageSize: entry.maximumPageSize, allowCount: entry.allowCount, selectable: entry.selectable,
            filterable: Object.fromEntries(entry.filterable.map(filter => [filter.property, filter.operators])),
            sortable: Object.fromEntries(entry.sortable.map(sort => [sort.property, sort.directions])),
            ...(entry.requiredFilters ? { requiredFilters: entry.requiredFilters } : {}),
          }])),
        }
      }
      const responseShapes = operation['x-registry-responseShapes']
      const registryRecordSingle = operation['x-registry-responseShape'] === 'RegistryRecordSingleV1'
        || responseShapes && typeof responseShapes === 'object' && !Array.isArray(responseShapes)
          && responseShapes['application/json'] === 'RegistryRecordSingleV1'
      if (breg && typeof recordType === 'string' && id === 'records.' + recordType + '.get'
          && operation['x-registry-operation'] === 'get'
          && registryRecordSingle) {
        const profileParameter = parameterMap.get('query:accessProfile')?.value
        const required = profileParameter?.required === true
        const profileType = !profileParameter ? 'never' : profiles?.length ? profile : 'string'
        const acceptJson = responseMedia.size > 1
        if (acceptJson) checksJsonMedia = true
        readTypes.push('  ' + quote(recordType) + ': CallOptions & { accessProfile?: ' + profileType + ' }')
        readRows.push('  ' + quote(recordType) + ': Extract<Operations[' + quote(id) + ']["output"], { data: unknown }>["data"]')
        readRoutes[recordType] = { operation: id, takesProfile: Boolean(profileParameter), required, profiles,
          ...(acceptJson ? { acceptJson: true } : {}) }
      }
      const action = operation['x-registry-action']
      const routeKind = operation['x-registry-routeKind']
      if (breg && action && typeof action === 'object') {
        if (typeof action.id === 'string' && Array.isArray(action.inputs)) {
          actionInputs[action.id] = { display: action.display, inputMode: action.inputMode, inputs: action.inputs }
        }
        if (routeKind === 'invoke' && operation['x-registry-operation'] === 'start') {
          reviewedActions.add(action.id)
          proposalActions.push({ id: action.id, operation: id, slots: (action.attachments ?? []).map((slot: Node) => slot.id) })
        }
        if (routeKind === 'availability') {
          const request = availabilityRequest ?? fail(pointer, 'availability needs a JSON request schema')
          const input = request.schema.properties?.input
          const branches: Node[] = request.schema.oneOf ?? []
          if (!input?.properties || !branches.length) fail(request.pointer, 'availability needs input fields and target variants')
          const inputPath = child(child(child(request.pointer, 'properties'), 'input'), 'properties')
          const targets = branches.map((branch, index) => {
            const name = branch.properties?.targetInput?.const
            const branchInput = branch.properties?.input
            const required = new Set<string>([...(input.required ?? []), ...(branchInput?.required ?? [])])
            if (typeof name !== 'string' || !required.has(name) || [...required].some(key => !Object.hasOwn(input.properties, key))) {
              fail(request.pointer, 'availability target variant needs a declared required input')
            }
            const branchPath = child(child(request.pointer, 'oneOf'), String(index))
            const branchFieldsPath = child(child(child(branchPath, 'properties'), 'input'), 'properties')
            const fields = members(input.properties).map(([key, schema]) => {
              const commonType = describe(schema, child(inputPath, key))
              const branchSchema = branchInput?.properties?.[key]
              const branchType = branchSchema === undefined ? commonType : describe(branchSchema, child(branchFieldsPath, key))
              const fieldType = commonType === branchType ? commonType : commonType + ' & ' + branchType
              return quote(key) + (required.has(key) ? '' : '?') + ': ' + fieldType
            })
            return { name, input: '{ ' + fields.join('; ') + ' }' }
          })
          availability.push({ id: action.id, operation: id, profile, targets })
        }
        if (routeKind === 'invoke' && operation['x-registry-operation'] === 'invoke') {
          invoke.push({ id: action.id, operation: id, body: requestType, keys: action.requiredConditionKeys, profile, attachments: hasAttachments })
        }
        if (routeKind === 'target-conditions') {
          conditions.push({ id: action.id, operation: id, body: requestType, profile, result })
        }
      }
    }
  }
  for (const route of listedReceipts) {
    if (!seenReceipts.has(route)) fail('/paths', 'listed receipt lookup ' + route + ' is missing')
  }
  const actionMethods: string[] = []
  if (breg) {
    for (const action of invoke) {
      settings.onAction?.(action.id, 'invoke', 0)
      const body = '(' + action.body + ')'
      const fields = ['accessProfile?: ' + action.profile,
        action.keys?.length ? 'preconditions: NonNullable<' + body + '["preconditions"]>' : 'preconditions?: never']
      if (action.attachments) fields.push('attachments: ' + body + '["attachments"]')
      const options = ['CallOptions', '{ ' + fields.join('; ') + ' }']
      const required = Boolean(action.keys?.length || action.attachments)
      actionMethods.push('  invoke(action: ' + quote(action.id) + ', input: ' + body + '["input"], options' +
        (required ? '' : '?') + ': ' + options.join(' & ') + '): Promise<Answer<Operations[' + quote(action.operation) + ']["output"]>>')
    }
    if (invoke.length || reviewedActions.size) {
      if (!invoke.length) actionMethods.push('  invoke(action: never, input: never): Promise<never>')
      actionMethods.push('  async invoke(action: string, input: object, options: CallOptions & { accessProfile?: string; preconditions?: object; attachments?: object } = {}): Promise<Answer<unknown>> {\n' +
        '    switch (action) {\n' + invoke.map(action => '      case ' + quote(action.id) + ': return this.#call(' + quote(action.operation) +
          ', { ...options, query: { accessProfile: options.accessProfile }, body: { input, preconditions: options.preconditions, attachments: options.attachments } })').join('\n') +
        '\n' + [...reviewedActions].map(id => '      case ' + quote(id) + ':').join('\n') +
        (reviewedActions.size ? '\n        throw new TypeError("This Action starts a proposal. Use proposals to start it.")' : '') +
        '\n      default: throw new TypeError("Unknown Action")\n    }\n  }')
    }
    for (const action of availability) {
      const multiple = action.targets.length > 1
      const answer = 'Operations[' + quote(action.operation) + ']["output"]["availability"]'
      for (const target of action.targets) {
        actionMethods.push('  available(action: ' + quote(action.id) + ', input: ' + target.input +
          ', options' + (multiple ? '' : '?') + ': CallOptions & DescribeOptions & { accessProfile?: ' + action.profile +
          '; targetInput' + (multiple ? '' : '?') + ': ' + quote(target.name) +
          ' }): Promise<ActionAvailability<Extract<' + answer + ', { missingInputs: string[] }>["missingInputs"][number]>>')
      }
    }
    if (availability.length) {
      actionMethods.push('  async available(action: string, input: object, options: CallOptions & DescribeOptions & { accessProfile?: string; targetInput?: string } = {}): Promise<ActionAvailability> {')
      actionMethods.push('    const { accessProfile, targetInput, clientSentences, guardLabels, ...call } = options')
      actionMethods.push('    switch (action) {')
      for (const action of availability) {
        actionMethods.push('      case ' + quote(action.id) + ': {')
        const target = action.targets.length === 1 ? 'targetInput ?? ' + quote(action.targets[0]!.name) : 'targetInput'
        actionMethods.push('        const { data: { availability } } = await this.#call<Operations[' + quote(action.operation) +
          ']["output"]>(' + quote(action.operation) + ', { ...call, query: { accessProfile }, body: { input, targetInput: ' + target + ' } })')
        actionMethods.push('        return actionAvailability(availability, { clientSentences, guardLabels })')
        actionMethods.push('      }')
      }
      actionMethods.push('      default: throw new TypeError("Unknown Action availability")', '    }', '  }')
    }
    if (conditions.length) {
      actionMethods.push('  get conditions(): Client["targetConditions"] { return this.targetConditions.bind(this) }')
    }
    for (const action of conditions) {
      actionMethods.push('  targetConditions(action: ' + quote(action.id) + ', input: (' + action.body + ')["input"], options' +
        '?: CallOptions & { accessProfile?: ' + action.profile + ' }): Promise<(' + action.result + ')["preconditions"]>')
    }
    if (conditions.length) {
      actionMethods.push('  async targetConditions(action: string, input: object, options: CallOptions & { accessProfile?: string } = {}): Promise<unknown> {\n' +
        '    switch (action) {\n' + conditions.map(action => '      case ' + quote(action.id) +
          ': return (await this.#call<' + action.result + '>(' + quote(action.operation) +
          ', { ...options, query: { accessProfile: options.accessProfile }, body: { input } })).data.preconditions').join('\n') +
        '\n      default: throw new TypeError("Unknown Action")\n    }\n  }')
    }
  }
  function compileRule(pointer: string): Node | boolean {
    const rule = rules.get(pointer)
    if (rule === undefined) return fail(pointer, 'missing audited rule')
    if (typeof rule === 'boolean') return rule
    const compiled = { ...rule }
    for (const key of ['properties', 'patternProperties']) {
      if (rule[key]) compiled[key] = Object.fromEntries(members(rule[key]).map(([name]) =>
        [key === 'patternProperties' ? unicodePattern(name, child(child(pointer, key), name)) : name,
          compileRule(child(child(pointer, key), name))]))
    }
    for (const key of ['items', 'propertyNames', 'not', 'if', 'then', 'else', 'additionalProperties']) {
      const next = child(pointer, key)
      if (rules.has(next)) compiled[key] = compileRule(next)
    }
    for (const key of ['allOf', 'oneOf', 'anyOf', 'prefixItems']) {
      if (rule[key]) compiled[key] = rule[key].map((_: unknown, index: number) =>
        compileRule(child(child(pointer, key), String(index))))
    }
    return compiled
  }
  const compiledRules = [...validationRoots].sort().map(pointer => [pointer, compileRule(pointer)] as const)
  const sourceHash = createHash('sha256').update(source).digest('hex')
  const canonicalListOptions = Object.values(listRules).some(rule => rule.paginationParameters)
  const mixedRecordLists = Object.values(listRules).some(rule => rule.acceptJson)
  const mixedRecordReads = Object.values(readRoutes).some(route => route.acceptJson)
  const callSignature = 'call<K extends keyof Operations>(operation: K, ...args: Operations[K]["required"] extends true ? [Operations[K]["input"]] : [Operations[K]["input"]?]): Promise<' +
    (conditionalAnswers.length ? 'OperationAnswer<K>' : 'Answer<Operations[K]["output"]>') + '>'
  return [
    generatedVersionComment,
    '// Source SHA-256 ' + sourceHash,
    ...[...used].sort().map(pointer => '// Unconstrained JSON ' + pointer),
    'import { assertClientVersion, type Transport, type Answer, type CallOptions, type JsonValue, type Operation, type Page, type RequestValues, type ResponseVariant, type WireBytes, type WireText } from ' + quote(settings.coreImport ?? packageName + '/core'),
    ...(discoveryProblems ? ['import { matchesTrace } from ' + quote(settings.coreImport ?? packageName + '/core')] : []),
    ...(availability.length ? ['import { actionAvailability, type ActionAvailability, type DescribeOptions } from ' + quote(settings.coreImport ?? packageName + '/core')] : []),
    ...(availabilityReasons.size ? ['import { sentence } from ' + quote(settings.coreImport ?? packageName + '/core')] : []),
    'import { validator } from ' + quote(settings.schemaImport ?? packageName + '/schema'),
    ...(listTypes.length ? [
      'import { listPage, listQuery, type FieldValue, type Filter, type ListPage, type ListRequest, type ListRules } from ' +
        quote(settings.coreImport ?? packageName + '/core'),
    ] : []),
    '',
    ...[...types].map(([name, type]) => 'export type ' + name + ' = ' + type),
    '',
    'export interface Operations {', ...opTypes, '}',
    ...(proposalActions.length ? [
      '',
      'export interface ProposalActions {',
      ...proposalActions.map(action => '  ' + quote(action.id) + ': { input: Operations[' + quote(action.operation) +
        ']["input"]["body"]["input"]; slot: ' + (action.slots.map(value => quote(value)).join(' | ') || 'never') + ' }'),
      '}',
    ] : []),
    ...(listTypes.length ? [
      '',
      '// The row each list returns, and the list options its query profiles allow.',
      'export interface ListRows {', ...listRowTypes, '}',
      'export interface ListOptions {', ...listTypes, '}',
      'const listRules: Record<string, ListRules & { operation: string; acceptJson?: boolean }> = JSON.parse(' + quote(quote(listRules)) + ')',
    ] : []),
    ...(readTypes.length ? [
      '',
      'interface ReadRows {', ...readRows, '}',
      'export interface ReadOptions {', ...readTypes, '}',
      'const readRoutes: Record<string, { operation: string; takesProfile: boolean; required: boolean; profiles?: string[]; acceptJson?: boolean }> = JSON.parse(' +
        quote(quote(readRoutes)) + ')',
    ] : []),
    ...(listTypes.length || readTypes.length ? [
      '',
      'type RecordEnvelope = { recordId: string; revisionId: string; domainData: unknown }',
      'export interface RecordRow<Data> { id: string; revision: string; data: Data }',
      'function recordRow<Data>(record: RecordEnvelope & { domainData: Data }): RecordRow<Data> {',
      '  return { id: record.recordId, revision: record.revisionId, data: record.domainData }',
      '}',
    ] : []),
    ...(checksJsonMedia ? [
      '',
      'function receivedJson(headers: Headers): boolean {',
      '  return headers.get("content-type")?.split(";", 1)[0]?.trim().toLowerCase() === "application/json"',
      '}',
    ] : []),
    ...(conditionalAnswers.length ? [
      'interface ConditionalAnswers {', ...conditionalAnswers, '}',
      'type OperationAnswer<K extends keyof Operations> = K extends keyof ConditionalAnswers ? ConditionalAnswers[K] : Answer<Operations[K]["output"]>',
    ] : []),
    '',
    'const rules: Record<string, unknown> = Object.fromEntries([',
    ...compiledRules.map(([pointer, rule]) => '  [' + quote(pointer) + ', JSON.parse(' + quote(quote(rule)) + ')],'),
    '])',
    'const routes: Record<string, Operation> = Object.create(null)',
    ...(actionReceipts.length ? [
      'const actionReceiptFields = ' + quote(actionReceiptFields),
      'const actionReceipts = new Map<string, string[]>(' + quote(actionReceipts) + ')',
    ] : []),
    ...(discoveryProblems ? [
      'const knownProblems: Record<string, { status: number; code: string }> = Object.fromEntries(' + quote(discoveryProblems) + ')',
      'const knownCodes = new Set(Object.values(knownProblems).map(problem => problem.code))',
      'function discoveryProblem(value: unknown, headers: Headers): boolean {',
      '  if (!value || typeof value !== "object") return false',
      '  // A problem is classified by type, status and code; title and detail are prose a server may reword.',
      '  const problem = value as Record<string, unknown>',
      '  const { type, status, code, title, traceId } = problem',
      '  if (typeof title !== "string" || typeof type !== "string" || typeof status !== "number" || status < 400 || status >= 600) return false',
      '  const known = Object.hasOwn(knownProblems, type) ? knownProblems[type] : undefined',
      '  if ((known || traceId !== undefined || headers.has("traceparent")) && !matchesTrace(headers, traceId)) return false',
      '  // A later release may add a code under a known type; another known type\'s code stays a contradiction.',
      '  const validCode = typeof code === "string" && code.length <= 128',
      '    && /^[a-z0-9]+(?:-[a-z0-9]+)*(?:\\.[a-z0-9]+(?:-[a-z0-9]+)*)*$/u.test(code)',
      '  const prefix = "https://id.registrystack.org/problems/registry-discovery/"',
      '  const suffix = type.slice(prefix.length)',
      '  const valid = known',
      '    ? known.status === status && (code === undefined || known.code === code || (validCode && !knownCodes.has(code)))',
      '    : (code === undefined || validCode) && type.startsWith(prefix) && suffix.length <= 128 && /^[a-z0-9]+(?:-[a-z0-9]+)*$/u.test(suffix)',
      '  if (valid) {',
      '    delete problem.title',
      '    delete problem.detail',
      '  }',
      '  return valid',
      '}',
    ] : []),
    'type Definition = Omit<Operation, "responses"> & { problems?: Record<string, string>;' +
      (schemas.OAuthError ? ' oauthErrors?: Record<string, string>;' : '') +
      ' responses: Record<number, Array<ResponseVariant & { rule?: string }>> }',
    'const definitions: Record<string, Definition> = Object.fromEntries([',
    ...members(definitions).map(([id, definition]) => '  [' + quote(id) + ', JSON.parse(' + quote(quote(definition)) + ')],'),
    '])',
    'for (const [id, definition] of Object.entries(definitions)) {',
    '  const responses: Operation["responses"] = {}',
    '  for (const [status, variants] of Object.entries(definition.responses)) {',
    '    responses[Number(status)] = variants.map(variant => ({ ...variant, validate: variant.rule === undefined ? undefined : validator(rules, rules[variant.rule]) }))',
    '  }',
    '  routes[id] = { ...definition, operationId: id, ' + (product ? 'product: ' + quote(product) + ', ' : '') + 'responses, ' +
      (discoveryProblems
        ? 'problemValidators: { default: discoveryProblem }'
        : 'problemValidators: Object.fromEntries(Object.entries(definition.problems ?? {}).map(([status, rule]) => [status, validator(rules, rules[rule])]))') +
      (schemas.OAuthError ? ', oauthErrorValidators: Object.fromEntries(Object.entries(definition.oauthErrors ?? {}).map(([status, rule]) => [status, validator(rules, rules[rule], true)]))' : '') + ' }',
    '}',
    '',
    ...(product === 'flow' ? [`// Session adds the proof and confines a page to the signed-in person's cases.
export type PageOperations = {
  [K in "startRun" | "listOwnRuns" | "getRun"]: {
    input: Omit<Operations[K]["input"], "headers">
    required: K extends "listOwnRuns" ? false : Operations[K]["required"]
    output: K extends "getRun" ? Schema_OwnRun : Operations[K]["output"]
  }
}
function readRunAs(schema: "Status" | "OwnRun"): Operation {
  const read = routes.getRun!
  const validate = validator(rules, rules["/components/schemas/" + schema])
  return { ...read, responses: { ...read.responses,
    200: read.responses[200]!.map(variant => ({ ...variant, validate })) } }
}
const readStatus = readRunAs("Status")
const pageRoutes: Record<keyof PageOperations, Operation> = {
  startRun: routes.startRun!,
  listOwnRuns: routes.listOwnRuns!,
  getRun: readRunAs("OwnRun"),
}

export class PageClient {
  readonly #transport: Transport
  constructor(transport: Transport) {
    assertClientVersion(${quote(packageVersion)})
    this.#transport = transport
  }
  async call<K extends keyof PageOperations>(operation: K, ...args: PageOperations[K]["required"] extends true
    ? [PageOperations[K]["input"]] : [PageOperations[K]["input"]?]): Promise<Answer<PageOperations[K]["output"]>> {
    if (!Object.hasOwn(pageRoutes, operation)) throw new TypeError("Unknown page operation")
    if (args[0] && "headers" in args[0]) throw new TypeError("Session sets the proof for this call")
    return this.#transport.call(pageRoutes[operation], args[0])
  }
}
`] : []),
    'export class Client {',
    ...(breg ? [
      '  static readonly registryMetadataProblems = Object.freeze({ ...routes.getRegistryMetadata?.problemValidators })',
    ] : []),
    '  readonly #transport: ' + (breg ? 'Pick<Transport, "call" | "profile">' : 'Transport'),
    '  constructor(transport: ' + (breg ? 'Pick<Transport, "call" | "profile">' : 'Transport') + ') {',
    ...(product && (serverOnly.includes(product) || product === 'flow') ? [
      "    if ((globalThis as { document?: unknown }).document !== undefined) throw new TypeError('This product client runs only on a server.')",
    ] : []),
    '    assertClientVersion(' + quote(packageVersion) + ')',
    '    this.#transport = transport',
    '  }',
    ...(product === 'flow' ? [
      '  call(operation: "getRun", options: Operations["getRun"]["input"] & { headers?: { "Txn-Token"?: never } }): Promise<Answer<Schema_Status>>',
      '  ' + callSignature,
    ] : []),
    '  async ' + callSignature + ' {',
    '    return this.#call(operation, args[0])' + (conditionalAnswers.length ? ' as Promise<OperationAnswer<K>>' : ''),
    '  }',
    '  #call<T>(operation: string, options: RequestValues = {}): Promise<Answer<T>> {',
    ...(product === 'flow' ? [
      '    if (operation === "getRun" && !Object.entries(options.headers ?? {}).some(([key, value]) =>',
      '      key.toLowerCase() === "txn-token" && value !== undefined)) return this.#transport.call(readStatus, options)',
    ] : []),
    '    const route = routes[operation]',
    '    if (!route) throw new TypeError("Unknown operation")',
    ...(actionReceipts.length ? [
      '    const body = options.body',
      '    const fields = actionReceipts.get(operation)',
      '    if (fields && body && typeof body === "object" && actionReceiptFields.some(name => name in body)) {',
      '      // Snapshot once. Optional fields set to undefined are absent from JSON.',
      '      const envelope: Record<string, unknown> = { ...body }',
      '      const keys = Object.keys(envelope).filter(key => envelope[key] !== undefined)',
      '      const field = actionReceiptFields.find(name => keys.includes(name))',
      '      if (field && !fields.includes(field)) throw new TypeError("Unsupported Action receipt operation")',
      '      const required = field ?? "input"',
      '      const value = envelope[required]',
      '      if (actionReceiptFields.some(name => name in body && !Object.hasOwn(envelope, name)) || (field && keys.length !== 1)',
      '          || !keys.includes(required) || !value || typeof value !== "object" || Array.isArray(value)) {',
      '        throw new TypeError("Receipt lookup takes only the original command")',
      '      }',
      '      const target = field ? { ...route, mutating: field === "settleReceipt", requiresExistingKey: true } : route',
      '      return this.#transport.call({ ...target, keptBodyFields: [required] }, { ...options, body: envelope })',
      '    }',
    ] : []),
    '    return this.#transport.call(route, options)',
    '  }',
    ...pageMethods,
    ...(listTypes.length ? [
      '  list<K extends keyof ListOptions>(recordType: K, ...args: {} extends ListOptions[K] ? [options?: ListOptions[K]] : [options: ListOptions[K]]): Promise<ListPage<RecordRow<ListRows[K]["domainData"]>>>',
      '  async list(recordType: string, options: ListRequest & { after?: string' +
        (canonicalListOptions ? '; cursor?: string' : '') +
        ' } = {}): Promise<ListPage<RecordRow<unknown>>> {',
      '    const rules = Object.hasOwn(listRules, recordType) ? listRules[recordType] : undefined',
      '    if (!rules) throw new TypeError("Unknown record type for list")',
      ...(canonicalListOptions ? [
        '    const { accessProfile, where, orderBy, select, count, top, limit, after, cursor, ...call } = options',
        '    const continuationName = rules.paginationParameters ? "cursor" : "after"',
        '    const continuation = rules.paginationParameters ? cursor : after',
        '    if ((rules.paginationParameters ? after : cursor) !== undefined) throw new TypeError("Use " + continuationName + " for continuation.")',
        '    if (continuation !== undefined && [where, orderBy, select, count, top, limit].some(value => value !== undefined)) {',
        '      throw new TypeError("Use " + continuationName + " without first-page query options.")',
        '    }',
        '    if (continuation !== undefined && (typeof continuation !== "string" || !continuation)) throw new TypeError("Use a nonempty " + continuationName + ".")',
        '    const query = listQuery(rules, options, continuation, this.#transport.profile)',
      ] : [
        '    const { accessProfile, where, orderBy, select, count, top, after, ...call } = options',
        '    if (after !== undefined && [where, orderBy, select, count, top].some(value => value !== undefined)) {',
        '      throw new TypeError("Use after without where, orderBy, select, count or top.")',
        '    }',
        '    if (after !== undefined && (typeof after !== "string" || !after)) throw new TypeError("Use a nonempty cursor for after.")',
        '    const query = listQuery(rules, options, after, this.#transport.profile)',
      ]),
      '    const ' + (mixedRecordLists ? '{ data, headers }' : '{ data }') +
        ' = await this.#call<{ items: RecordEnvelope[]; pageInfo: { nextCursor?: string | null }; count?: number }>(rules.operation, { ...call, ...(rules.acceptJson ? { accept: "application/json" } : {}), query })',
      ...(mixedRecordLists ? [
        '    if (rules.acceptJson && !receivedJson(headers)) throw new TypeError("Expected an application/json response")',
      ] : []),
      '    const page = listPage(data)',
      '    return { ...page, items: page.items.map(recordRow) }',
      '  }',
    ] : []),
    ...(readTypes.length ? [
      '  read<K extends keyof ReadOptions>(recordType: K, id: string, ...args: {} extends ReadOptions[K] ? [options?: ReadOptions[K]] : [options: ReadOptions[K]]): Promise<RecordRow<ReadRows[K]["domainData"]>>',
      '  async read(recordType: string, id: string, options: CallOptions & { accessProfile?: string } = {}): Promise<RecordRow<unknown>> {',
      '    const route = Object.hasOwn(readRoutes, recordType) ? readRoutes[recordType] : undefined',
      '    if (!route) throw new TypeError("Unknown record type for read")',
      '    const { accessProfile: explicitProfile, ...call } = options',
      '    const accessProfile = route.takesProfile && explicitProfile === undefined ? this.#transport.profile : explicitProfile',
      '    if (route.required && accessProfile === undefined) throw new TypeError("Reading " + recordType + " needs an access profile.")',
      '    if (accessProfile !== undefined) {',
      '      if (!route.takesProfile) throw new TypeError("Reading " + recordType + " takes no access profile.")',
      '      if (typeof accessProfile !== "string" || (route.profiles && !route.profiles.includes(accessProfile))) {',
      '        throw new TypeError(explicitProfile === undefined ? "The client\'s default access profile is not one this record type publishes, so name one on the call." : "Unknown access profile for reading " + recordType + ".")',
      '      }',
      '    }',
      '    const ' + (mixedRecordReads ? '{ data, headers }' : '{ data }') +
        ' = await this.#call<{ data: RecordEnvelope }>(route.operation, { ...call, ...(route.acceptJson ? { accept: "application/json" } : {}), path: { record_id: id }, query: { accessProfile } })',
      ...(mixedRecordReads ? [
        '    if (route.acceptJson && !receivedJson(headers)) throw new TypeError("Expected an application/json response")',
      ] : []),
      '    return recordRow(data.data)',
      '  }',
    ] : []),
    ...actionMethods, '}',
    '',
    ...(breg ? [
      'export const profiles = ' + JSON.stringify([...accessProfiles].sort()) + ' as const',
      'export type AccessProfile = typeof profiles[number]',
      'export const reasons = {',
      ...[...availabilityReasons].sort().map(reason => '  ' + quote(reason) + ': sentence(' + quote('availability.' + reason) + '),'),
      '} as const',
      '',
      '// Each Action\'s display text and inputs exactly as the source document declares them.',
      'export const actionInputs = ' + JSON.stringify(Object.fromEntries(Object.entries(actionInputs).sort(([a], [b]) => a < b ? -1 : 1)), null, 2) + ' as const',
      '',
    ] : []),
  ].join('\n')
}

export function checkOutput(expected: string, actual: string, path: string): void {
  if (expected !== actual) throw new Error('Generated client drift: ' + path)
}

export function generateFile(
  input: string, output: string, check: boolean, breg?: boolean, allowUnconstrained: readonly string[] = [], localImports = false,
): void {
  if (!localImports) checkInstalledClient(resolve(output))
  const local = (name: string) => {
    const path = relative(dirname(resolve(output)), fileURLToPath(new URL(name, import.meta.url))).split('\\').join('/')
    return path.startsWith('.') ? path : './' + path
  }
  const result = generate(readFileSync(input, 'utf8'), {
    breg, product: basename(output, '.ts'), allowUnconstrained,
    ...(localImports ? { coreImport: local('core.ts'), schemaImport: local('schema.ts') } : {}),
  })
  if (check) checkOutput(result, readFileSync(output, 'utf8'), output)
  else writeFileSync(output, result)
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  const flags = process.argv.slice(2)
  const files = flags.filter(arg => !arg.startsWith('--'))
  try {
    const prefix = '--allow-unconstrained='
    const allowed = flags.filter(arg => arg.startsWith(prefix)).map(arg => arg.slice(prefix.length))
    if (files.length !== 2 || flags.some(arg => arg.startsWith('--') && arg !== '--check' && arg !== '--breg' && arg !== '--local-imports' && !arg.startsWith(prefix))) {
      throw new Error('Usage: node generate.ts [--check] [--breg] [--local-imports] [--allow-unconstrained=/pointer] source.json client.ts')
    }
    generateFile(files[0]!, files[1]!, flags.includes('--check'), flags.includes('--breg') || undefined, allowed, flags.includes('--local-imports'))
  } catch (error) {
    console.error(error instanceof Error ? error.message : error)
    process.exitCode = 1
  }
}

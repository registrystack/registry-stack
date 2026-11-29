import { isAlias, isMap, isNode, isPair, isScalar, isSeq, parseAllDocuments } from 'yaml'

export const MAXIMUM_MANIFEST_BYTES = 1024 * 1024
export const MAXIMUM_MANIFEST_DEPTH = 128

export interface YamlManifestHeader {
  apiVersion?: string
  kind?: string
}

const CONTROL_CHAR_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/u
const BASE_PREFIX_RE = /^0(?:[xX][0-9a-fA-F]+|[oO][0-7]+|[bB][01]+)$/u
const LEADING_ZERO_NUMBER_RE = /^0[0-9]+(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?$/u
const BARE_LEADING_DOT_RE = /^\.[0-9]+(?:[eE][-+]?[0-9]+)?$/u
const BARE_TRAILING_DOT_RE = /^[0-9]+\.(?:[eE][-+]?[0-9]+)?$/u

function isAmbiguousPlainNumber(text: string): boolean {
  const unsigned = text.startsWith('-') || text.startsWith('+') ? text.slice(1) : text
  const lower = unsigned.toLowerCase()
  if (lower === '.inf' || lower === '.nan') return true
  return BASE_PREFIX_RE.test(unsigned)
    || LEADING_ZERO_NUMBER_RE.test(unsigned)
    || BARE_LEADING_DOT_RE.test(unsigned)
    || BARE_TRAILING_DOT_RE.test(unsigned)
}

function classifyDocumentError(code: string): string {
  if (code === 'BAD_ALIAS') return 'YAML anchors and aliases are not allowed'
  if (code === 'MULTIPLE_ANCHORS') return 'YAML anchors are not allowed'
  if (code === 'TAG_RESOLVE_FAILED' || code === 'BAD_COLLECTION_TYPE' || code === 'MULTIPLE_TAGS') {
    return 'YAML tags are not allowed'
  }
  if (code === 'RESOURCE_EXHAUSTION') return 'YAML nesting exceeds ' + MAXIMUM_MANIFEST_DEPTH + ' levels'
  return 'YAML manifest has syntax errors'
}

/**
 * Parse and validate a single-document YAML 1.2 manifest mapping and return its
 * top-level string `apiVersion` and `kind` fields.
 *
 * Mirrors the platform YAML subset: one root mapping, complete syntax, unique
 * string mapping keys at every level, nesting bounded at 128 levels, no
 * aliases or anchors (and never expands aliases), no explicit tags, no merge
 * keys, no ambiguous plain numbers, and no disallowed control characters.
 */
export function parseYamlManifestHeader(source: string): YamlManifestHeader {
  const docs = parseAllDocuments(source, {
    version: '1.2',
    schema: 'core',
    strict: true,
    // Disable the parser's O(n^2) per-entry key scan; the single linear AST walk below is the duplicate authority.
    uniqueKeys: false,
    merge: false,
    resolveKnownTags: false,
    logLevel: 'silent',
    prettyErrors: false,
  })
  if ('empty' in docs) {
    if (docs.errors.length > 0) throw new Error(classifyDocumentError(docs.errors[0]!.code))
    throw new Error('YAML manifest must contain a single document')
  }
  if (docs.length !== 1) {
    throw new Error('YAML manifest must contain a single document')
  }
  const doc = docs[0]!
  if (doc.errors.length > 0) {
    throw new Error(classifyDocumentError(doc.errors[0]!.code))
  }
  if (doc.warnings.length > 0) {
    throw new Error(classifyDocumentError(doc.warnings[0]!.code))
  }
  const root = doc.contents
  if (!root) throw new Error('YAML manifest root must be a mapping')
  if (isAlias(root)) throw new Error('YAML aliases are not allowed')
  if ('anchor' in root && root.anchor !== undefined) throw new Error('YAML anchors are not allowed')
  if (root.tag !== undefined) throw new Error('YAML tags are not allowed')
  if (!isMap(root)) throw new Error('YAML manifest root must be a mapping')

  const stack: Array<{ node: unknown; depth: number }> = [{ node: root, depth: 1 }]
  while (stack.length > 0) {
    const { node, depth } = stack.pop()!
    if (isAlias(node)) throw new Error('YAML aliases are not allowed')
    if (!isNode(node)) throw new Error('YAML manifest has an unsupported node')
    if ('anchor' in node && node.anchor !== undefined) throw new Error('YAML anchors are not allowed')
    if (node.tag !== undefined) throw new Error('YAML tags are not allowed')

    if (isMap(node)) {
      if (depth > MAXIMUM_MANIFEST_DEPTH) {
        throw new Error('YAML nesting exceeds ' + MAXIMUM_MANIFEST_DEPTH + ' levels')
      }
      const seen = new Set<string>()
      for (const item of node.items) {
        if (!isPair(item)) throw new Error('YAML mapping entry is malformed')
        const key = item.key
        if (isAlias(key)) throw new Error('YAML aliases are not allowed')
        if (!isScalar(key)) throw new Error('YAML mapping keys must be scalar strings')
        if (key.anchor !== undefined) throw new Error('YAML anchors are not allowed')
        if (key.tag !== undefined) throw new Error('YAML tags are not allowed')
        if (typeof key.value !== 'string') throw new Error('YAML mapping keys must be strings')
        if (CONTROL_CHAR_RE.test(key.value)) throw new Error('YAML control characters are not allowed')
        if (key.type === 'PLAIN') {
          if (key.value === '<<') throw new Error('YAML merge keys are not allowed')
          if (isAmbiguousPlainNumber(key.value)) throw new Error('YAML ambiguous plain numbers are not allowed')
        }
        if (seen.has(key.value)) throw new Error('duplicate YAML mapping key')
        seen.add(key.value)
        if (item.value !== null && item.value !== undefined) {
          stack.push({ node: item.value, depth: depth + 1 })
        }
      }
    } else if (isSeq(node)) {
      if (depth > MAXIMUM_MANIFEST_DEPTH) {
        throw new Error('YAML nesting exceeds ' + MAXIMUM_MANIFEST_DEPTH + ' levels')
      }
      for (const item of node.items) {
        if (item !== null && item !== undefined) {
          stack.push({ node: item, depth: depth + 1 })
        }
      }
    } else if (isScalar(node)) {
      if (typeof node.value === 'string' && CONTROL_CHAR_RE.test(node.value)) {
        throw new Error('YAML control characters are not allowed')
      }
      if (node.type === 'PLAIN') {
        const raw = typeof node.value === 'string' ? node.value : (node.source ?? '')
        if (isAmbiguousPlainNumber(raw)) throw new Error('YAML ambiguous plain numbers are not allowed')
      }
    }
  }

  const header: YamlManifestHeader = {}
  for (const item of root.items) {
    if (!isPair(item) || !isScalar(item.key) || typeof item.key.value !== 'string') continue
    if (item.key.value === 'apiVersion' && isScalar(item.value) && typeof item.value.value === 'string') {
      header.apiVersion = item.value.value
    } else if (item.key.value === 'kind' && isScalar(item.value) && typeof item.value.value === 'string') {
      header.kind = item.value.value
    }
  }
  return header
}

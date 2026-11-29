import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { MAXIMUM_MANIFEST_BYTES, parseYamlManifestHeader } from '../manifest-yaml.ts'

const ADAPTER_API = 'id.registrystack.org/formats/adapter/project/v1alpha1'
const ADAPTER_KIND = 'AdapterProject'

const validCases: ReadonlyArray<readonly [string, string]> = [
  ['plain block mapping', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\n`],
  ['double-quoted scalars', `apiVersion: "${ADAPTER_API}"\nkind: "${ADAPTER_KIND}"\n`],
  ['single-quoted keys and markers', `---\n# comment\n'apiVersion': '${ADAPTER_API}' # inline\n"kind": '${ADAPTER_KIND}'\n...\n# trailing\n`],
  ['explicit flow mapping key', `{apiVersion: ${ADAPTER_API}, ? kind: ${ADAPTER_KIND}}\n`],
  ['explicit block mapping keys', `? apiVersion\n: ${ADAPTER_API}\n? kind\n: ${ADAPTER_KIND}\n`],
  ['flow JSON form', `{"apiVersion":"${ADAPTER_API}","kind":"${ADAPTER_KIND}"}\n`],
  ['YAML 1.2 directive with BOM and CRLF', `\uFEFF%YAML 1.2\r\n---\r\napiVersion: ${ADAPTER_API}\r\nkind: ${ADAPTER_KIND}\r\n`],
  ['block scalar and unicode escape', `notes: |\n  apiVersion: wrong\n  kind: Wrong\napiVersion: >-\n  ${ADAPTER_API}\nkind: "\\u0041dapterProject"\n`],
  ['quoted merge-like, numeric, and indicator-like sibling values', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\n"<<": {a: 1}\n"1": ok\n'true': ok\nstar: "*"\ntagLike: "!custom"\nanchorLike: "&name"\n`],
  ['nesting at exact 128-level bound', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\ndeep: ${'['.repeat(127)}${']'.repeat(127)}\n`],
]

for (const [label, source] of validCases) {
  test('manifest YAML accepts ' + label, () => {
    const header = parseYamlManifestHeader(source)
    assert.deepEqual(header, { apiVersion: ADAPTER_API, kind: ADAPTER_KIND })
  })
}

const thrownCases: ReadonlyArray<readonly [string, string, RegExp]> = [
  ['explicit flow duplicate key', `{apiVersion: ${ADAPTER_API}, kind: ${ADAPTER_KIND}, ? kind: Other}`, /duplicate/iu],
  ['explicit flow duplicate key without value', `{apiVersion: ${ADAPTER_API}, kind: ${ADAPTER_KIND}, ? kind}`, /duplicate/iu],
  ['duplicate top-level quoted vs plain key', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\n"kind": Other\n`, /duplicate/iu],
  ['duplicate unicode-escaped key', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\n"\\u006bind": Other\n`, /duplicate/iu],
  ['duplicate nested mapping key', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\nnested:\n  a: 1\n  a: 2\n`, /duplicate/iu],
  ['duplicate decoded unicode key in nested block mapping', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\nnested:\n  alpha: 1\n  "\\u0061lpha": 2\n`, /duplicate/iu],
  ['duplicate flow nested mapping key', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\nnested: {a: 1, a: 2}\n`, /duplicate/iu],
  ['duplicate decoded unicode key in nested flow mapping', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\nnested: {alpha: 1, "\\u0061lpha": 2}\n`, /duplicate/iu],
  ['duplicate escaped single-quoted vs double-quoted flow key', `{apiVersion: "${ADAPTER_API}", kind: "${ADAPTER_KIND}", 'a''b': 1, "a'b": 2}\n`, /duplicate/iu],
  ['duplicate explicit block scalar key vs plain key', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\n? |-\n  kind\n: Other\n`, /duplicate/iu],
  ['malformed nested flow collection', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\nmap: [}\n  ]\n`, /syntax/iu],
  ['unclosed flow sequence', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\nitems: [1, 2\n`, /syntax/iu],
  ['tab indentation', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\nnested:\n\ta: 1\n`, /syntax/iu],
  ['anchor on root mapping', `&root\napiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\n`, /anchor/iu],
  ['anchor on sibling value', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\nshared: &a value\n`, /anchor/iu],
  ['anchor inside nested mapping', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\nnested:\n  shared: &a value\n`, /anchor/iu],
  ['anchor on empty value', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\nempty: &a\n`, /anchor/iu],
  ['anchor on key', `apiVersion: ${ADAPTER_API}\n&k kind: ${ADAPTER_KIND}\n`, /anchor/iu],
  ['alias on sibling value', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\nother: *missing\n`, /alias/iu],
  ['alias inside nested sequence', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\nitems:\n  - *missing\n`, /alias/iu],
  ['lone star alias', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\nscope: *\n`, /alias/iu],
  ['alias bomb without expansion', [
    `apiVersion: ${ADAPTER_API}`,
    `kind: ${ADAPTER_KIND}`,
    'a: &a [x, x, x, x, x, x, x, x, x, x]',
    'b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]',
    'c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]',
    'd: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]',
    'e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]',
    'f: &f [*e, *e, *e, *e, *e, *e, *e, *e, *e, *e]',
    'g: &g [*f, *f, *f, *f, *f, *f, *f, *f, *f, *f]',
    'h: &h [*g, *g, *g, *g, *g, *g, *g, *g, *g, *g]',
    'i: &i [*h, *h, *h, *h, *h, *h, *h, *h, *h, *h]',
  ].join('\n') + '\n', /anchor|alias/iu],
  ['standard !!str tag on header', `apiVersion: !!str ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\n`, /tag/iu],
  ['standard !!map tag on sibling', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\nextra: !!map {}\n`, /tag/iu],
  ['application-specific scalar tag', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\nextra: !custom value\n`, /tag/iu],
  ['application-specific mapping tag', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\nextra: !custom {a: 1}\n`, /tag/iu],
  ['nested application-specific tag', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\nnested:\n  extra: !custom value\n`, /tag/iu],
  ['tag on empty value', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\nempty: !custom\n`, /tag/iu],
  ['non-specific tag', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\nextra: ! value\n`, /tag/iu],
  ['TAG directive with custom tag', `%TAG !app! tag:example.org,2026:app/\n---\napiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\nextra: !app!item x\n`, /tag/iu],
  ['plain merge key', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\n<<: {a: 1}\n`, /merge/iu],
  ['plain numeric key', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\n1: value\n`, /string/iu],
  ['plain boolean key', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\ntrue: value\n`, /string/iu],
  ['plain null key', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\n~: value\n`, /string/iu],
  ['plain empty key', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\n: value\n`, /string/iu],
  ['complex sequence key', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\n? [a, b]\n: value\n`, /scalar/iu],
  ['ambiguous plain number (leading zero)', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\nport: 0123\n`, /ambiguous/iu],
  ['ambiguous plain number (hex)', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\nmask: 0x1F\n`, /ambiguous/iu],
  ['ambiguous plain number (infinity)', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\nlimit: .inf\n`, /ambiguous/iu],
  ['control character in double-quoted value', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\nnote: "\\u0000"\n`, /control/iu],
  ['nesting past 128-level bound', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\ndeep: ${'['.repeat(128)}${']'.repeat(128)}\n`, /128/u],
  ['1 MiB of open brackets without stack crash', '['.repeat(MAXIMUM_MANIFEST_BYTES), /128|syntax/iu],
  ['multi-document stream', `---\napiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\n---\nkind: Second\n`, /single document/iu],
  ['trailing empty second document', `---\napiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\n---\n`, /single document/iu],
  ['trailing content after document end', `---\napiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\n...\nextra: 1\n`, /single document/iu],
  ['empty stream', '# comment only\n', /single document/iu],
  ['sequence root', `- ${ADAPTER_API}\n- ${ADAPTER_KIND}\n`, /mapping/iu],
]

for (const [label, source, pattern] of thrownCases) {
  test('manifest YAML refuses ' + label, () => {
    assert.throws(() => parseYamlManifestHeader(source), pattern)
  })
}

test('manifest YAML strips only one leading BOM so double BOM does not match apiVersion', () => {
  const header = parseYamlManifestHeader(`\uFEFF\uFEFFapiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\n`)
  assert.equal(header.apiVersion, undefined)
  assert.equal(header.kind, ADAPTER_KIND)
})

test('manifest YAML accepts every maintained Adapter example project.yaml', () => {
  const examplesRoot = fileURLToPath(new URL('../../../products/adapter/examples', import.meta.url))
  const entries = readdirSync(examplesRoot, { withFileTypes: true }).filter(entry => entry.isDirectory())
  assert.ok(entries.length > 0)
  let checked = 0
  for (const entry of entries) {
    const manifestPath = join(examplesRoot, entry.name, 'project.yaml')
    let text: string
    try {
      text = readFileSync(manifestPath, 'utf8')
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') continue
      throw error
    }
    const header = parseYamlManifestHeader(text)
    assert.deepEqual(header, { apiVersion: ADAPTER_API, kind: ADAPTER_KIND }, entry.name)
    checked += 1
  }
  assert.ok(checked >= 3, 'expected at least 3 maintained Adapter examples')
})

function buildWideManifest(blockCount: number, flowCount: number, extraBlockLine = '', extraFlowItem = ''): string {
  const lines = [
    `apiVersion: ${ADAPTER_API}`,
    `kind: ${ADAPTER_KIND}`,
    'wide:',
  ]
  for (let i = 0; i < blockCount; i += 1) {
    lines.push(`  k${String(i).padStart(5, '0')}: 1`)
  }
  if (extraBlockLine) lines.push(extraBlockLine)
  const flowItems: string[] = []
  for (let i = 0; i < flowCount; i += 1) {
    flowItems.push(`f${String(i).padStart(4, '0')}: 1`)
  }
  if (extraFlowItem) flowItems.push(extraFlowItem)
  lines.push(`flow: {${flowItems.join(', ')}}`, '')
  return lines.join('\n')
}

function measureDuplicateCheckWork<T>(fn: () => T): {
  result?: T
  error?: unknown
  arraySomeComparisons: number
  setAdditions: number
  setHasLookups: number
} {
  const originalSome = Array.prototype.some
  const originalSetAdd = Set.prototype.add
  const originalSetHas = Set.prototype.has
  let arraySomeComparisons = 0
  let setAdditions = 0
  let setHasLookups = 0
  Array.prototype.some = function (predicate, thisArg) {
    return originalSome.call(this, function (this: unknown, value: unknown, index: number, array: unknown[]) {
      arraySomeComparisons += 1
      return predicate.call(this, value, index, array)
    }, thisArg)
  }
  Set.prototype.add = function (value) {
    setAdditions += 1
    return originalSetAdd.call(this, value)
  }
  Set.prototype.has = function (value) {
    setHasLookups += 1
    return originalSetHas.call(this, value)
  }
  try {
    return { result: fn(), arraySomeComparisons, setAdditions, setHasLookups }
  } catch (error) {
    return { error, arraySomeComparisons, setAdditions, setHasLookups }
  } finally {
    Array.prototype.some = originalSome
    Set.prototype.add = originalSetAdd
    Set.prototype.has = originalSetHas
  }
}

test('manifest YAML validates wide mappings in single linear AST pass without parser quadratic scan', () => {
  const small = buildWideManifest(3_500, 500)
  const wide = buildWideManifest(39_500, 500)
  assert.ok(Buffer.byteLength(wide, 'utf8') <= MAXIMUM_MANIFEST_BYTES)

  const smallRun = measureDuplicateCheckWork(() => parseYamlManifestHeader(small))
  assert.equal(smallRun.error, undefined)
  assert.deepEqual(smallRun.result, { apiVersion: ADAPTER_API, kind: ADAPTER_KIND })
  assert.equal(smallRun.arraySomeComparisons, 0, 'parser uniqueKeys scan must be disabled')
  // 4 root keys (apiVersion, kind, wide, flow) + 3,500 block keys + 500 flow keys = 4,004
  assert.equal(smallRun.setAdditions, 4_004)
  assert.ok(smallRun.setHasLookups <= 8_000)

  const wideRun = measureDuplicateCheckWork(() => parseYamlManifestHeader(wide))
  assert.equal(wideRun.error, undefined)
  assert.deepEqual(wideRun.result, { apiVersion: ADAPTER_API, kind: ADAPTER_KIND })
  assert.equal(wideRun.arraySomeComparisons, 0, 'parser uniqueKeys scan must be disabled on 40k-key manifest')
  // 4 root keys + 39,500 block keys + 500 flow keys = 40,004
  assert.equal(wideRun.setAdditions, 40_004)
  // Adding 36,000 block keys increases Set.has lookups by exactly 36,000 (1 per key).
  assert.equal(wideRun.setHasLookups - smallRun.setHasLookups, 36_000)

  const dupBlock = measureDuplicateCheckWork(() =>
    parseYamlManifestHeader(buildWideManifest(39_500, 500, '  "\\u006b39499": 2')))
  assert.ok(dupBlock.error instanceof Error)
  assert.match(dupBlock.error.message, /duplicate YAML mapping key/u)
  assert.equal(dupBlock.arraySomeComparisons, 0)
  assert.equal(dupBlock.setAdditions, 40_004,
    'AST walk must be the single duplicate authority and stop at the duplicate key')

  const dupFlow = measureDuplicateCheckWork(() =>
    parseYamlManifestHeader(buildWideManifest(3_500, 500, '', '? "\\u00660499": 2')))
  assert.ok(dupFlow.error instanceof Error)
  assert.match(dupFlow.error.message, /duplicate YAML mapping key/u)
  assert.equal(dupFlow.arraySomeComparisons, 0)
  assert.ok(dupFlow.setAdditions > 0 && dupFlow.setAdditions <= 4_004,
    'AST walk must catch decoded explicit flow duplicates linearly')
})

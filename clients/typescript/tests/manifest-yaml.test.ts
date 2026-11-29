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
  ['duplicate flow nested mapping key', `apiVersion: ${ADAPTER_API}\nkind: ${ADAPTER_KIND}\nnested: {a: 1, a: 2}\n`, /duplicate/iu],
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

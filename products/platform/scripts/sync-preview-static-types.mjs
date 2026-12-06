// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { readFile, writeFile } from 'node:fs/promises'

const source = new URL('../../../clients/typescript/preview/static-types.json', import.meta.url)
const reference = new URL('../../../deploy/examples/business-registration/static-types.json', import.meta.url)
const args = process.argv.slice(2)
assert.ok(args.length === 1 && ['--check', '--write'].includes(args[0]),
  'Usage: node products/platform/scripts/sync-preview-static-types.mjs --check|--write')
const expected = await readFile(source)
if (args[0] === '--write') {
  await writeFile(reference, expected)
} else {
  assert.ok(expected.equals(await readFile(reference)),
    'The reference host static types differ from the preview. Run node products/platform/scripts/sync-preview-static-types.mjs --write.')
}

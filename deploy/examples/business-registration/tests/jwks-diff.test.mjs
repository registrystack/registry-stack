// The backup and restore check compares the issuer's published keys before and
// after a restore. When they differ it must say how, naming key IDs and field
// names only, never key material.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { jwksDifferences } from './jwks-diff.mjs'

const rsa = { kid: 'rsa-1', kty: 'RSA', alg: 'RS256', use: 'sig', n: 'secret-looking-modulus', e: 'AQAB' }
const ec = { kid: 'ec-1', kty: 'EC', alg: 'ES256', use: 'sig', crv: 'P-256', x: 'x-coordinate', y: 'y-coordinate' }

test('the same keys in the same order agree', () => {
  assert.deepEqual(jwksDifferences({ keys: [rsa, ec] }, { keys: [rsa, ec] }), [])
})

// ThunderID does not publish its keys in a stable order, so order is no difference.
test('the same keys in another order agree', () => {
  assert.deepEqual(jwksDifferences({ keys: [rsa, ec] }, { keys: [ec, rsa] }), [])
})

test('missing, added and changed keys name key IDs and fields, never values', () => {
  const changed = { ...ec, x: 'other-coordinate', alg: 'ES384' }
  const differences = jwksDifferences({ keys: [rsa, ec] }, { keys: [changed, { ...rsa, kid: 'rsa-2' }] })
  assert.deepEqual(differences, [
    'key rsa-1 missing after restore',
    'key rsa-2 added after restore',
    'key ec-1 changed fields: alg,x',
  ])
  for (const line of differences) {
    for (const value of ['secret-looking-modulus', 'other-coordinate', 'x-coordinate', 'ES384']) {
      assert.ok(!line.includes(value), line)
    }
  }
})

test('the command prints the differences and exits non-zero', t => {
  const root = mkdtempSync(join(tmpdir(), 'jwks-diff-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  writeFileSync(join(root, 'before.json'), JSON.stringify({ keys: [rsa, ec] }))
  writeFileSync(join(root, 'after.json'), JSON.stringify({ keys: [ec] }))
  writeFileSync(join(root, 'same.json'), JSON.stringify({ keys: [ec, rsa] }))
  const script = fileURLToPath(new URL('./jwks-diff.mjs', import.meta.url))
  const differ = spawnSync('node', [script, join(root, 'before.json'), join(root, 'after.json')], { encoding: 'utf8' })
  assert.equal(differ.status, 1)
  assert.equal(differ.stderr, 'key rsa-1 missing after restore\n')
  const same = spawnSync('node', [script, join(root, 'before.json'), join(root, 'same.json')], { encoding: 'utf8' })
  assert.equal(same.status, 0, same.stderr)
})

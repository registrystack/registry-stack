// The token scan refuses a JWT or a bearer credential in the service log or a
// product audit file, and refuses a run with no audit file to scan.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const scan = fileURLToPath(new URL('token-scan.mjs', import.meta.url))
const jwt = ['eyJhbGciOiJFUzI1NiJ9', 'eyJzdWIiOiJzeW50aGV0aWMifQ', 'c2lnbmF0dXJlLXN5bnRoZXRpYw'].join('.')

function host(t, { log = 'started\n', audit = '{"event":"read"}\n', extra = 0 } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'token-scan-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const product of ['breg', 'session']) {
    mkdirSync(join(root, product, 'audit'), { recursive: true })
    if (audit !== null) writeFileSync(join(root, product, 'audit/audit.jsonl'), audit)
  }
  for (let index = 0; index < extra; index++) {
    writeFileSync(join(root, 'breg', `audit/rotated-${index}.jsonl`), '{"event":"read"}\n')
  }
  writeFileSync(join(root, 'services.log'), log)
  return spawnSync('node', [scan, join(root, 'services.log'), root, 'breg', 'session'], { encoding: 'utf8' })
}

test('clean logs and audit files pass', t => {
  const result = host(t)
  assert.equal(result.status, 0, result.stderr)
})

test('a JWT in an audit file is refused, naming the file but not the value', t => {
  const result = host(t, { audit: `{"token":"${jwt}"}\n` })
  assert.notEqual(result.status, 0)
  assert.match(result.stderr, /A token value appears in \/breg\/audit\/audit\.jsonl/)
  assert.ok(!result.stderr.includes(jwt))
})

test('a bearer credential in the service log is refused', t => {
  const result = host(t, { log: 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz\n' })
  assert.notEqual(result.status, 0)
  assert.match(result.stderr, /A token value appears in/)
})

test('a run without audit files to scan is refused', t => {
  const result = host(t, { audit: null })
  assert.notEqual(result.status, 0)
  assert.match(result.stderr, /No audit file in \/breg\/audit/)
})

test('each named product needs its own audit file', t => {
  const result = host(t, { audit: null, extra: 3 })
  assert.notEqual(result.status, 0)
  assert.match(result.stderr, /No audit file in \/session\/audit/)
})

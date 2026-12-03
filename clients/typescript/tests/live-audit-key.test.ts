import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { writeTextAuditKey } from './live/harness.ts'

test('the live text audit fixture writes 32 bytes as private hex text', t => {
  const root = mkdtempSync(join(tmpdir(), 'rstack-ts-audit-key-test-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const path = join(root, 'audit-key')

  writeTextAuditKey(path)

  const key = readFileSync(path, 'utf8')
  assert.ok(/^[0-9a-f]{64}$/u.test(key), 'expected exactly 64 lowercase hex characters')
  assert.equal(Buffer.from(key, 'hex').length, 32)
  if (process.platform !== 'win32') {
    assert.equal(statSync(path).mode & 0o777, 0o600)
  }
})

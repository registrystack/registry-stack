import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import assert from 'node:assert/strict'
import test from 'node:test'

const wrapper = fileURLToPath(new URL('../function-node.sh', import.meta.url))

test('PF-8 refuses a bracketed IPv6 products door and preserves valid proxy exemptions', (t) => {
  const scratch = mkdtempSync(join(tmpdir(), 'function-node-'))
  t.after(() => rmSync(scratch, { recursive: true }))
  writeFileSync(join(scratch, 'node'), '#!/usr/bin/env bash\nset -euo pipefail\nprintf "node: %s\\n" "$NO_PROXY"\n', {
    mode: 0o700,
  })

  function run(address) {
    return spawnSync('bash', [wrapper], {
      env: {
        ...process.env,
        PATH: scratch + delimiter + process.env.PATH,
        REGISTRY_FUNCTIONS_EGRESS_PROXY: 'http://egress:3128',
        REGISTRY_FUNCTIONS_PRODUCTS_URL: address,
      },
      encoding: 'utf8',
    })
  }

  for (const address of ['[::1]', '[::1]:8130']) {
    const result = run(address)
    assert.equal(result.status, 1)
    assert.equal(result.stdout, '')
    assert.match(result.stderr, /use a name or an IPv4 address/)
  }

  for (const [address, exemption] of [
    ['127.0.0.1:8130', '127.0.0.1:8130'],
    ['door.example.test:8130', 'door.example.test:8130'],
    ['unix:/run/door.sock', ''],
  ]) {
    const result = run(address)
    assert.equal(result.status, 0)
    assert.equal(result.stderr, '')
    assert.equal(result.stdout, `node: ${exemption}\n`)
  }
})

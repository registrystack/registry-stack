import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import assert from 'node:assert/strict'
import test from 'node:test'

const preload = fileURLToPath(new URL('../egress-fetch.mjs', import.meta.url))

function run(address, proxy = 'http://egress:3128') {
  return spawnSync(process.execPath, [
    '--import', preload, '-e',
    'console.log(JSON.stringify([process.env.HTTP_PROXY, process.env.NO_PROXY, process.env.http_proxy]))',
  ], {
    env: {
      ...process.env,
      http_proxy: 'http://ignored.example.test:3128',
      REGISTRY_FUNCTIONS_EGRESS_PROXY: proxy,
      REGISTRY_FUNCTIONS_PRODUCTS_URL: address,
    },
    encoding: 'utf8',
  })
}

test('PF-8 refuses a bracketed IPv6 products door and preserves valid proxy exemptions', () => {
  for (const address of ['[::1]', '[::1]:8130']) {
    const result = run(address)
    assert.notEqual(result.status, 0)
    assert.equal(result.stdout, '')
    assert.match(result.stderr, /use a name or an IPv4 address/)
  }

  for (const [address, exemption] of [
    ['127.0.0.1:8130', '127.0.0.1:8130'],
    ['door.example.test:8130', 'door.example.test:8130'],
    ['unix:/run/door.sock', ''],
  ]) {
    const result = run(address)
    assert.equal(result.status, 0, result.stderr)
    assert.equal(result.stderr, '')
    assert.deepEqual(JSON.parse(result.stdout), ['http://egress:3128', exemption, null])
  }
})

test('the preload accepts a host with no proxy and refuses a proxy with a path', () => {
  const local = run('127.0.0.1:8130', '')
  assert.equal(local.status, 0, local.stderr)
  assert.equal(JSON.parse(local.stdout)[2], 'http://ignored.example.test:3128')
  const invalid = run('127.0.0.1:8130', 'http://egress:3128/path')
  assert.notEqual(invalid.status, 0)
  assert.match(invalid.stderr, /HTTP or HTTPS origin/)
})

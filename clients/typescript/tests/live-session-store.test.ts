import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { parse } from 'yaml'
import {
  liveProcessEnv,
  sessionTestDatabaseUrl,
  startLiveEnvironment,
  writeSessionStore,
} from './live/harness.ts'

const variable = 'SESSION_TEST_DATABASE_URL'
const syntheticUrl = 'postgresql://synthetic-role:synthetic-password@127.0.0.1:5432/synthetic_session'

function withoutVariable(t: test.TestContext): void {
  const saved = process.env[variable]
  delete process.env[variable]
  t.after(() => {
    if (saved === undefined) delete process.env[variable]
    else process.env[variable] = saved
  })
}

test('the live harness refuses to start without a disposable Session test database', async t => {
  withoutVariable(t)

  await assert.rejects(startLiveEnvironment(), (error: Error) => {
    assert.match(error.message, /SESSION_TEST_DATABASE_URL/u)
    assert.match(error.message, /disposable/u)
    return true
  })
})

test('the Session test database variable is required and never repeated', () => {
  for (const source of [{}, { [variable]: '' }]) {
    assert.throws(() => sessionTestDatabaseUrl(source), (error: Error) => {
      assert.match(error.message, /^Set SESSION_TEST_DATABASE_URL /u)
      return true
    })
  }
  assert.equal(sessionTestDatabaseUrl({ [variable]: syntheticUrl }), syntheticUrl)
})

test('the Session store block names private files and holds no credential', t => {
  const root = mkdtempSync(join(tmpdir(), 'rstack-ts-session-store-test-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))

  const text = writeSessionStore(root, syntheticUrl)

  assert.equal(text, [
    'session:',
    '  store:',
    '    database:',
    '      runtimeUrlRef: secret:file/store-database-url',
    '      migrationUrlRef: secret:file/store-database-url',
    '      transport: loopback-plaintext',
    '    sealingKeys:',
    '      current:',
    '        version: 1',
    '        keyRef: secret:file/store-sealing-key',
    '',
  ].join('\n'))
  assert.deepEqual(parse(text), {
    session: {
      store: {
        database: {
          runtimeUrlRef: 'secret:file/store-database-url',
          migrationUrlRef: 'secret:file/store-database-url',
          transport: 'loopback-plaintext',
        },
        sealingKeys: { current: { version: 1, keyRef: 'secret:file/store-sealing-key' } },
      },
    },
  })
  for (const secret of ['synthetic-role', 'synthetic-password', '127.0.0.1', 'synthetic_session']) {
    assert.ok(!text.includes(secret), 'the runtime file holds no part of the database URL')
  }

  const urlPath = join(root, 'store-database-url')
  const keyPath = join(root, 'store-sealing-key')
  assert.equal(readFileSync(urlPath, 'utf8'), syntheticUrl)
  assert.equal(readFileSync(keyPath).length, 32)
  if (process.platform !== 'win32') {
    assert.equal(statSync(urlPath).mode & 0o777, 0o600)
    assert.equal(statSync(keyPath).mode & 0o777, 0o600)
  }
})

test('child processes never inherit the Session test database variable', t => {
  const saved = process.env[variable]
  process.env[variable] = syntheticUrl
  t.after(() => {
    if (saved === undefined) delete process.env[variable]
    else process.env[variable] = saved
  })

  const env = liveProcessEnv()

  assert.equal(env[variable], undefined)
  assert.ok(!Object.values(env).some(value => value?.includes('synthetic-password')))
})

// Local proof only. Change the serving containers without replacing state or running administration.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { setTimeout as pause } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { referenceHost } from './reference-browser.mjs'
import { holdsToken } from './tokens.mjs'

const products = ['breg', 'casework', 'coordinator', 'messaging']
const layouts = {
  'service runtime': {
    image: 'REFERENCE_SERVICE_RUNTIME_IMAGE', overlay: 'compose.service-runtime.yaml',
    services: products, path: '/usr/local/bin/registry-service-runtime',
  },
  compact: {
    image: 'REFERENCE_COMPACT_IMAGE', overlay: 'compose.compact.yaml',
    services: ['compact'], path: '/usr/local/bin/registry-compact',
  },
}

function inspect(id, field) {
  const result = spawnSync('docker', ['inspect', '--format', field, id], { encoding: 'utf8' })
  assert.equal(result.status, 0, 'Could not inspect a reference container.')
  return result.stdout.trim()
}

// Compose drops the old logs when it replaces a container. Check both streams
// after shutdown, including the final drain, while the exact ID still exists.
function checkStoppedLogs(container, product) {
  const failure = 'Could not collect the stopped ' + product + ' logs.'
  let result
  try {
    result = spawnSync('docker', ['logs', container], { encoding: 'utf8', maxBuffer: 16 << 20, timeout: 10_000 })
  } catch {
    throw new Error(failure)
  }
  const { status, error, stdout, stderr } = result
  if (error || status !== 0 || typeof stdout !== 'string' || typeof stderr !== 'string') throw new Error(failure)
  if (holdsToken(stdout) || holdsToken(stderr)) throw new Error('A token value appears in the stopped ' + product + ' logs.')
}

export function retainedReview({ config, appPort, issuerPort, composeArgs, compose, inProducts, checkGateway }) {
  const layout = Object.values(layouts).find(item => process.env[item.image])
  assert.ok(layout, 'The rollback proof needs a local shared image.')
  const overlay = fileURLToPath(new URL('../reviewed-notice/' + layout.overlay, import.meta.url))
  assert.deepEqual(composeArgs.slice(-2), ['--file', overlay], 'The shared image overlay must be last.')
  const native = referenceHost({ config, appPort, issuerPort, composeArgs: composeArgs.slice(0, -2) }).compose
  const id = (service, layer = compose) => {
    const value = layer('ps', '-q', service).trim()
    assert.match(value, /^[a-f0-9]{12,64}$/, 'Expected one running ' + service + ' container.')
    return value
  }
  const peers = () => ['postgres', 'session', 'upstreams', 'mail-relay'].map(service =>
    inspect(id(service), '{{.Id}} {{.State.StartedAt}}'))
  const originalPeers = peers()
  const originalImage = inspect(id(layout.services[0]), '{{.Image}}')
  assert.match(originalImage, /^sha256:[0-9a-f]{64}$/)

  return async direction => {
    const started = performance.now()
    const [before, target, after] = direction === 'native'
      ? [layout.services, native, products] : [products, compose, layout.services]
    // Only the native layout names products the shared container replaced.
    const source = before === layout.services ? compose : native
    const previous = before.map(service => id(service, source))
    source('stop', '--timeout', '35', 'gateway')
    if (before.includes('compact')) {
      // The overlay's own stop period covers the shared process's drain.
      source('stop', 'compact')
    } else {
      source('stop', '--timeout', '35', 'coordinator')
      source('stop', '--timeout', '35', 'breg', 'casework', 'messaging')
    }
    for (const [index, container] of previous.entries()) {
      assert.equal(inspect(container, '{{.State.Status}} {{.State.ExitCode}}'), 'exited 0',
        before[index] + ' did not drain cleanly.')
      checkStoppedLogs(container, before[index])
    }
    // Removing the services the target layout does not have leaves no second
    // owner of a product's database and audit file to start later.
    target('up', '--detach', '--no-deps', '--remove-orphans', '--pull', 'never', '--wait', '--wait-timeout', '90', ...after)
    for (const product of after) {
      const container = id(product, target)
      assert.ok(!previous.includes(container), product + ' was not replaced.')
      assert.equal(inspect(container, '{{.Path}}'), direction === 'native' ? '/opt/native/' + product : layout.path)
      assert.equal(inspect(container, '{{.Image}}') === originalImage, direction === 'common')
    }
    // The public gateway stays closed until all four private readiness probes pass.
    inProducts(`
      import { setTimeout as pause } from 'node:timers/promises'
      const deadline = performance.now() + 30_000
      for (const port of [8100, 8500, 8108, 8107]) {
        for (;;) {
          if (performance.now() >= deadline) throw new Error('Product not ready on port ' + port)
          try {
            const response = await fetch('http://127.0.0.1:' + port + '/ready', { signal: AbortSignal.timeout(2000) })
            await response.text()
            if (response.ok) break
          } catch {}
          await pause(150)
        }
      }
    `)
    compose('start', 'gateway')
    const deadline = performance.now() + 30_000
    for (;;) {
      try {
        await checkGateway()
        break
      } catch (error) {
        if (!['ECONNREFUSED', 'ECONNRESET'].includes(error.code) || performance.now() >= deadline) throw error
        await pause(150)
      }
    }
    assert.deepEqual(peers(), originalPeers, 'A retained service changed during the switch.')
    return Math.round(performance.now() - started)
  }
}

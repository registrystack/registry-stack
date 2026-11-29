import { readFileSync } from 'node:fs'
import test from 'node:test'
import { startLiveEnvironment, type LiveEnvironment } from './harness.ts'
import { liveManifestEnv, type LiveManifest } from './manifest.ts'
import { registerServerLiveMatrix } from './products.live.ts'

const manifestPath = process.env[liveManifestEnv]

if (manifestPath) {
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8')) as LiveManifest
  registerServerLiveMatrix((name, fn) => test(name, fn), manifest, 'node')
} else {
  // Standalone execution starts and cleans up its own live environment.
  let env: LiveEnvironment | undefined
  test('live server matrix (node standalone)', async context => {
    env = await startLiveEnvironment()
    try {
      const cases: Array<{ name: string; fn: () => Promise<void> }> = []
      registerServerLiveMatrix((name, fn) => {
        cases.push({ name, fn })
      }, env.manifest, 'node')
      for (const entry of cases) {
        await context.test(entry.name, entry.fn)
      }
    } finally {
      await env.stop()
    }
  })
}

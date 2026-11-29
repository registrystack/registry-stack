import { liveManifestEnv, type LiveManifest } from '../manifest.ts'
import { registerServerLiveMatrix } from '../products.live.ts'

const manifestPath = Deno.env.get(liveManifestEnv)
if (!manifestPath) {
  throw new Error(`Set ${liveManifestEnv} or run via npm run test:live`)
}

const manifest = JSON.parse(await Deno.readTextFile(manifestPath)) as LiveManifest

registerServerLiveMatrix((name, fn) => {
  Deno.test({ name, fn })
}, manifest, 'deno')

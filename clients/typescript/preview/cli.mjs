#!/usr/bin/env node
import { readJson, versionLine } from './config.mjs'

try {
  const args = process.argv.slice(2)
  if (args.length === 1 && args[0] === '--version') {
    console.log(versionLine)
  } else if (args.length === 3 && ['build', 'build-functions', 'build-dev-ui'].includes(args[0])) {
    const { buildPreview } = await import('./build.mjs')
    await buildPreview(await readJson(args[1]), args[2], { functionsOnly: args[0] === 'build-functions', devUi: args[0] === 'build-dev-ui' })
  } else {
    throw new Error('Usage: registry-preview --version | registry-preview <build|build-functions|build-dev-ui> PLAN ARTIFACT_DIRECTORY')
  }
} catch (error) {
  console.error(error instanceof SyntaxError || error instanceof TypeError ? 'Invalid preview build input.' : error.message)
  process.exitCode = 1
}

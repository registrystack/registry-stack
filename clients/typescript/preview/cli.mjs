#!/usr/bin/env node
import { readJson, versionLine } from './config.mjs'

try {
  const args = process.argv.slice(2)
  const buildVerbs = ['build', 'build-functions', 'build-dev-ui', 'build-generation']
  if (args.length === 1 && args[0] === '--version') {
    console.log(versionLine)
  } else if (args.length === 6 && args[0] === 'forward-application') {
    const { startApplicationUi } = await import('./application-ui.mjs')
    const [, port, application, frontend, callbackPath, healthPath] = args
    const server = await startApplicationUi({ port: Number(port), application: new URL(application), frontend: new URL(frontend), callbackPath, healthPath })
    const close = () => server.close().catch(error => { console.error(error.message); process.exitCode = 1 })
    process.once('SIGINT', close)
    process.once('SIGTERM', close)
  } else if (args.length === 3 && buildVerbs.includes(args[0])) {
    const { buildPreview } = await import('./build.mjs')
    await buildPreview(await readJson(args[1]), args[2], { generation: ['build-generation', 'build-functions'].includes(args[0]), devUi: ['build-dev-ui', 'build-functions'].includes(args[0]) })
  } else {
    throw new Error('Usage: registry-preview --version | registry-preview <' + buildVerbs.join('|') + '> PLAN ARTIFACT_DIRECTORY')
  }
} catch (error) {
  console.error(error instanceof SyntaxError || error instanceof TypeError ? 'Invalid preview build input.' : error.message)
  process.exitCode = 1
}

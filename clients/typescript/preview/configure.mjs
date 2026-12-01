import { writeFile } from 'node:fs/promises'
import { parseArgs } from 'node:util'
import { checkRuntimeConfig, configure, readArtifact, versionLine } from './config.mjs'

try {
  const args = process.argv.slice(2)
  if (args.length === 1 && args[0] === '--version') {
    console.log(versionLine)
  } else {
    const artifact = await readArtifact()
    if (args.length === 1 && !args[0].startsWith('-')) {
      await checkRuntimeConfig(args[0], artifact)
    } else {
      const { values } = parseArgs({
        args,
        options: { deployment: { type: 'string' }, run: { type: 'string' }, out: { type: 'string' } },
      })
      if (!values.deployment || !values.run || !values.out) throw new Error('Supply --deployment, --run and --out.')
      const config = await configure({ artifact, deployment: values.deployment, runFile: values.run })
      await writeFile(values.out, JSON.stringify(config) + '\n', { flag: 'wx', mode: 0o600 })
    }
  }
} catch (error) {
  console.error(error instanceof TypeError || error instanceof SyntaxError ? 'Invalid preview configuration.' : error.message)
  process.exitCode = 1
}

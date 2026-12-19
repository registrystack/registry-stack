// Materialise an opt-in deployment for review. Never copy runtime secrets.
import { cp, mkdir, readFile, writeFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseDocument } from 'yaml'

export async function configure(mode, directory) {
  if (mode !== 'signed') throw new Error('Expected signed')
  await mkdir(directory, { mode: 0o700 })
  for (const name of ['dev-journeys.yaml', 'manifest.yaml', 'web', 'project', 'functions', 'package.json', 'package-lock.json', 'configure.mjs']) {
    await cp(join(import.meta.dirname, name), join(directory, name), { recursive: true })
  }
  async function edit(name, change) {
    const doc = parseDocument(await readFile(join(import.meta.dirname, name), 'utf8'))
    if (doc.errors.length) throw new Error('Invalid template ' + name)
    change(doc)
    await writeFile(join(directory, name), String(doc))
  }
  await edit('service.yaml', doc => {
    doc.setIn(['functions', 'publish-dhis2', 'callers', 'webhook'], {
      scheme: 'standard-webhooks', secret: 'births-notice', delivery: 'inline',
    })
    doc.setIn(['functions', 'publish-dhis2', 'limits', 'bodyBytes'], 4096)
  })
  await edit('dev.yaml', doc => doc.setIn(['preview', 'secrets', 'births-notice'], 'secret:file/births-notice'))
  await edit('project/registry.yaml', doc => doc.setIn(['statisticalDatasets', 'births', 'hooks'], [
    { id: 'release-notice', handler: { type: 'url', destinationId: 'births-observer' } },
  ]))
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [mode, directory, ...extra] = process.argv.slice(2)
  if (!directory || extra.length) throw new Error('Usage: node configure.mjs signed OUTPUT_DIRECTORY')
  await configure(mode, resolve(directory))
}

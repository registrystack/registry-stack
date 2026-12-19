// Materialise an opt-in deployment for review. Never copy runtime secrets.
import { cp, mkdir, readFile, writeFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseDocument } from 'yaml'

export async function configure(mode, directory) {
  if (!['signed', 'exact'].includes(mode)) throw new Error('Expected signed or exact')
  await mkdir(directory, { mode: 0o700 })
  for (const name of ['dev-journeys.yaml', 'manifest.yaml', 'web', 'project', 'functions', 'package.json', 'package-lock.json']) {
    await cp(join(import.meta.dirname, name), join(directory, name), {
      recursive: true, filter: path => !path.endsWith('.mjs'),
    })
  }
  async function edit(name, change) {
    const doc = parseDocument(await readFile(join(import.meta.dirname, name), 'utf8'))
    if (doc.errors.length) throw new Error('Invalid template ' + name)
    change(doc)
    await writeFile(join(directory, name), String(doc))
  }
  if (mode === 'exact') {
    await edit('manifest.yaml', doc => {
      doc.setIn(['public_services', 0, 'id'], 'births-restricted')
      doc.setIn(['public_services', 0, 'title'], 'Restricted birth counts')
    })
    await edit('service.yaml', doc => {
      const path = ['functions', 'publish-dhis2']
      doc.setIn(['service', 'publicService'], 'births-restricted')
      doc.setIn([...path, 'callers'], { machine: { roles: ['dhis2-exact'] } })
      doc.setIn([...path, 'asService', 'role'], 'dhis2-exact')
      doc.setIn([...path, 'secrets'], ['exact-base-url', 'exact-token'])
      doc.setIn([...path, 'outbound'], ['restricted.example.org'])
      doc.deleteIn(['roles', 'dhis2-publisher'])
      doc.setIn(['roles', 'dhis2-exact'], { actorKind: 'service', accessProfiles: { breg: ['births-exact-reader'] } })
    })
    await edit('dev.yaml', doc => doc.setIn(['preview', 'secrets'], {
      'exact-base-url': 'secret:file/exact-base-url', 'exact-token': 'secret:file/exact-token',
    }))
    await edit('project/registry.yaml', doc => {
      doc.deleteIn(['accessProfiles', 'births-release-reader'])
      doc.setIn(['statisticalDatasets', 'births', 'exactReads'], { accessProfile: 'statistics-officer' })
      doc.setIn(['accessProfiles', 'births-exact-reader'], {
        actorKind: 'service', requesterClients: ['births-restricted-functions-dhis2-exact'], principalClaim: 'sub',
        requiredScopes: ['registry:births:statistics:exact'],
        permissions: { datasets: [{ dataset: 'births', operations: ['read-exact'] }] },
      })
    })
    await cp(join(import.meta.dirname, 'restricted'), join(directory, 'functions/publish-dhis2'), { recursive: true })
    return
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
  if (!directory || extra.length) throw new Error('Usage: node configure.mjs signed|exact OUTPUT_DIRECTORY')
  await configure(mode, resolve(directory))
}

import { copyFile, cp, mkdir, readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { machineOnlyFunction } from './machine-door-proof.mjs'

const [root, yamlPath] = process.argv.slice(2)
const { parse, stringify } = await import(pathToFileURL(yamlPath))
const file = join(root, 'service.yaml')
const service = parse(await readFile(file, 'utf8'))
service.products.coordinator = { projects: { 'reference-coordinator': { path: 'coordinator' } } }
service.roles['coordinator-preview'] = { actorKind: 'human', accessProfiles: { coordinator: ['fixture-producer'] } }
service.functions['coordinator-check'] = { callers: { coordinator: {}, machine: {} } }
service.functions[machineOnlyFunction] = { callers: { machine: {} } }
for (const [name, source] of [['coordinator-check', 'check.ts'], [machineOnlyFunction, 'machine-only-check.ts']]) {
  const entry = join(root, 'functions', name)
  await mkdir(entry, { recursive: true })
  await copyFile(new URL(source, import.meta.url), join(entry, 'index.ts'))
}
await cp(new URL('workflow/', import.meta.url), join(root, 'coordinator'), { recursive: true })
await copyFile(new URL('runtime.yaml', import.meta.url), join(root, 'coordinator/runtime.yaml'))
await writeFile(file, stringify(service))
const devFile = join(root, 'dev.yaml')
const dev = parse(await readFile(devFile, 'utf8'))
if (dev.preview.actor) {
  const { actor, breg, page } = dev.preview
  dev.preview = { page, actors: { [actor]: { breg } } }
}
dev.audiences['reference-coordinator'] = 'urn:example:reference-coordinator'
dev.people['coordinator-preview'] = {
  subject: 'reference-coordinator-producer', client: 'reference-coordinator-producer', roles: ['coordinator-preview'],
}
await writeFile(devFile, stringify(dev))

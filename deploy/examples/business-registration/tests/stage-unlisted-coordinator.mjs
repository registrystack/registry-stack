// In the disposable issuer only, let the known Coordinator client request
// the page-only function's scope. Session's global client allow-list already
// admits this client through coordinator-check. The target's caller list
// stays exact, so the proof reaches the function-specific membership check.
import { readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { coordinatorId, pageFunctionScope } from '../coordinator/machine-door-proof.mjs'

const [yaml, config, generated] = process.argv.slice(2)
const { parseAllDocuments } = await import(pathToFileURL(yaml))
const read = async path => readFile(path, 'utf8')
const receipt = JSON.parse(await read(join(generated, 'identity-receipt.json')))
const original = receipt.clients[coordinatorId]
if (original?.coordinatorProject !== 'reference-coordinator' || !original.sub) {
  throw new Error('The identity receipt does not name the recipe Coordinator.')
}
const resources = join(config, 'thunderid', 'resources', 'resources.yaml')
const documents = parseAllDocuments(await read(resources))
if (documents.some(document => document.errors.length)) throw new Error('The issuer resources could not be parsed.')
const role = documents.find(document => document.get('resource_type') === 'role'
  && document.get('name') === 'Deployment ' + coordinatorId)
if (!role || !role.get('assignments').items.some(item => item.get('id') === original.sub)) {
  throw new Error('The generated issuer role is not assigned to the recipe Coordinator.')
}
const grant = role.get('permissions').items.find(item => item.get('permissions').items
  .some(scope => scope.value === 'function:coordinator-check'))
const server = documents.find(document => document.get('id') === grant?.get('resourceServerId')
  && document.get('resource_type') === 'resource_server')
const product = server?.get('resources').items.find(item => item.get('handle') === 'function')
if (!product) throw new Error('The issuer has no functions resource for the recipe Coordinator.')
const name = pageFunctionScope.slice('function:'.length)
product.get('actions').add({ handle: name, name, description: 'Permission ' + pageFunctionScope, kind: 'resource' })
grant.get('permissions').add(pageFunctionScope)
await writeFile(resources, documents.map(document => document.toString()).join('---\n'))

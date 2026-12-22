import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { Ajv2020 } from 'ajv/dist/2020.js'
import { parse } from 'yaml'
import { stageMainPlan } from './live/harness.ts'

type ProjectPath = { path: string }
type ServiceProject = ProjectPath | { projects: Record<string, ProjectPath> }
type ServiceRole = { actorKind?: string; accessProfiles?: Record<string, string[]> }
type DevPerson = { client: string; roles: string[]; subject: string }
type ProductProjectDocument = {
  accessProfiles?: Record<string, { actorKind?: string; requesterClients?: string[] }>
}

test('the live service project stages one authored inventory with matching audiences', t => {
  const root = mkdtempSync(join(tmpdir(), 'rstack-ts-plan-test-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const project = stageMainPlan(root, 'http://127.0.0.1:8081')
  const ajv = new Ajv2020({ strictSchema: false, validateFormats: false })

  function readCheckedConfig<T>(name: 'dev' | 'service'): T {
    const schema = new URL(`../../../products/platform/generated/dev/${name}.v1alpha1.schema.json`, import.meta.url)
    const validate = ajv.compile<T>(JSON.parse(readFileSync(schema, 'utf8')))
    const config: unknown = JSON.parse(readFileSync(join(project, `${name}.yaml`), 'utf8'))
    assert.ok(validate(config), `${name}.yaml: ${ajv.errorsText(validate.errors)}`)
    return config
  }

  const dev = readCheckedConfig<{ audiences: Record<string, string> }>('dev')
  const service = readCheckedConfig<{ products: Record<string, ServiceProject> }>('service')
  assert.equal(Object.hasOwn(dev, 'products'), false)

  const products = ['adapter', 'breg', 'casework', 'coordinator', 'discovery', 'documents', 'messaging', 'render', 'scheduling']
  assert.deepEqual(Object.keys(service.products).sort(), products)
  assert.deepEqual(Object.keys(dev.audiences).sort(), products)
  assert.equal(new Set(Object.values(dev.audiences)).size, products.length)
  for (const product of products) {
    const entry = service.products[product]
    assert.ok(entry)
    const reference = 'projects' in entry ? entry.projects[product] : entry
    assert.equal(reference?.path, product)
    assert.ok(statSync(join(project, product)).isDirectory())
  }
})

test('all staff browser grants name one subject across resources', t => {
  const root = mkdtempSync(join(tmpdir(), 'rstack-ts-plan-staff-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const project = stageMainPlan(root, 'http://127.0.0.1:8081')
  const { people } = parse(readFileSync(join(project, 'dev.yaml'), 'utf8')) as {
    people: Record<string, DevPerson>
  }
  const staff = people.staff!.subject
  assert.ok(staff)
  for (const alias of ['editor', 'custodian', 'scheduling-reader']) {
    assert.equal(people[alias]!.subject, staff, alias)
  }
})

test('the live service plan admits every requester client named by staged product profiles', t => {
  const root = mkdtempSync(join(tmpdir(), 'rstack-ts-plan-clients-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const project = stageMainPlan(root, 'http://127.0.0.1:8081')

  const service = parse(readFileSync(join(project, 'service.yaml'), 'utf8')) as {
    roles: Record<string, ServiceRole>
  }
  const dev = parse(readFileSync(join(project, 'dev.yaml'), 'utf8')) as {
    people: Record<string, DevPerson>
  }

  // Products staged into plan-main whose authored project files declare
  // accessProfiles maps. Documents and Messaging refuse startup when any
  // profile requesterClient is missing from the runtime issuer allowedClients
  // list built from dev.yaml people holding grants for that product.
  const stagedProjects: Array<{ product: string; file: string; requiresRequesterClients: boolean }> = [
    { product: 'breg', file: 'breg/registry.yaml', requiresRequesterClients: false },
    { product: 'casework', file: 'casework/casework.yaml', requiresRequesterClients: false },
    { product: 'documents', file: 'documents/documents.yaml', requiresRequesterClients: true },
    { product: 'messaging', file: 'messaging/messaging.yaml', requiresRequesterClients: true },
  ]

  for (const { product, file, requiresRequesterClients } of stagedProjects) {
    const document = parse(readFileSync(join(project, file), 'utf8')) as ProductProjectDocument
    const profiles = document.accessProfiles ?? {}
    assert.ok(Object.keys(profiles).length > 0, `${file} must declare accessProfiles`)

    const admittedClients = new Set<string>()
    for (const [personName, person] of Object.entries(dev.people)) {
      for (const roleName of person.roles) {
        const role = service.roles[roleName]
        assert.ok(role, `dev.yaml person ${personName} references unknown role ${roleName}`)
        const selected = role.accessProfiles?.[product]
        if (!selected || selected.length === 0) continue
        for (const profileName of selected) {
          assert.ok(
            Object.hasOwn(profiles, profileName),
            `service.yaml role ${roleName} selects unknown ${product} profile ${profileName}`,
          )
          const profile = profiles[profileName]
          if (profile?.actorKind && role.actorKind) {
            assert.equal(
              role.actorKind,
              profile.actorKind,
              `service.yaml role ${roleName} actorKind disagrees with ${product} profile ${profileName}`,
            )
          }
          if (profile?.requesterClients && profile.requesterClients.length > 0) {
            assert.ok(
              profile.requesterClients.includes(person.client),
              `dev.yaml person ${personName} uses client ${person.client}, which is not in ${product} profile ${profileName} requesterClients (${profile.requesterClients.join(', ')})`,
            )
          }
        }
        admittedClients.add(person.client)
      }
    }

    let checkedClients = 0
    for (const [profileName, profile] of Object.entries(profiles)) {
      for (const client of profile.requesterClients ?? []) {
        checkedClients += 1
        assert.ok(
          admittedClients.has(client),
          `${product} profile ${profileName} names requesterClient ${client}, which no dev.yaml person with a ${product} role admits (admitted: ${[...admittedClients].sort().join(', ')})`,
        )
      }
    }
    if (requiresRequesterClients) {
      assert.ok(checkedClients > 0, `${file} must declare at least one requesterClient`)
    }
  }
})

test('the live service plan gives a person every operator profile the workflow deployment needs', t => {
  const root = mkdtempSync(join(tmpdir(), 'rstack-ts-plan-operators-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const project = stageMainPlan(root, 'http://127.0.0.1:8081')
  const read = (path: string): unknown => parse(readFileSync(join(project, path), 'utf8'))
  const { roles } = read('service.yaml') as { roles: Record<string, ServiceRole> }
  const { people } = read('dev.yaml') as { people: Record<string, DevPerson> }
  const { deployment } = read('coordinator/runtime.yaml') as {
    deployment: {
      operatorProfiles: string[]
      recoveryProfiles: string[]
      authentication: { accessProfiles: Record<string, { requesterClients: string[]; subjects: string[] }> }
    }
  }

  // A development run keeps only the profiles a person holds, and Coordinator
  // refuses a workflow with office work that no operator can see.
  const operators = new Set([...deployment.operatorProfiles, ...deployment.recoveryProfiles])
  assert.ok(operators.size > 0)
  for (const profileName of operators) {
    const profile = deployment.authentication.accessProfiles[profileName]!
    const holder = Object.values(people).find(person =>
      person.roles.some(role => roles[role]?.accessProfiles?.coordinator?.includes(profileName)))
    assert.ok(holder, `no dev.yaml person holds the coordinator profile ${profileName}`)
    assert.ok(profile.requesterClients.includes(holder.client), holder.client)
    assert.ok(profile.subjects.includes(holder.subject), holder.subject)
  }
})

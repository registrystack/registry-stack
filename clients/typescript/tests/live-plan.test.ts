import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { Ajv2020 } from 'ajv/dist/2020.js'
import { stageMainPlan } from './live/harness.ts'

type ProjectPath = { path: string }
type ServiceProject = ProjectPath | { projects: Record<string, ProjectPath> }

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

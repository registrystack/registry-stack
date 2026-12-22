// Bind the deployment copy of the reviewed-notice workflow to the review
// policy that `caseworkctl check --format json` reported. The request in
// functions.rhai and the receipts in the fixtures name the same digest, so
// both change together: packaging refuses a fixture whose receipt names
// another policy. It prints nothing.
//
//   bind-review-policy.mjs CASEWORK_CHECK_REPORT WORKFLOW_PROJECT
import { readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

const [report, project] = process.argv.slice(2)
if (!project) throw new Error('Pass the Casework check report and the workflow project copy.')
const bindings = JSON.parse(readFileSync(report, 'utf8')).policyBindings ?? []
const binding = bindings.find(item => item.id === 'application-review')
if (binding?.version !== '1' || !/^sha256:[0-9a-f]{64}$/.test(binding.digest ?? '')) {
  throw new Error('Casework did not report the application-review policy binding.')
}
const functions = join(project, 'functions.rhai')
const pattern = /policy:\s*#\{id:\s*"application-review",\s*version:\s*"1",\s*digest:\s*"(sha256:[0-9a-f]{64})"\}/g
const requests = [...readFileSync(functions, 'utf8').matchAll(pattern)]
if (requests.length !== 1) throw new Error('The workflow must hold one review policy binding.')
const fixtures = readdirSync(join(project, 'fixtures')).filter(name => name.endsWith('.yaml'))
for (const file of [functions, ...fixtures.map(name => join(project, 'fixtures', name))]) {
  writeFileSync(file, readFileSync(file, 'utf8').replaceAll(requests[0][1], binding.digest))
}

// Stage the Casework profile's preview and inputs into a temporary directory and check the
// function that joins BReg and Casework in one signed call: what it may reach, the role it
// reaches Casework under, and the one producer Casework trusts it as.
// REFERENCE_YAML_MODULE names the yaml package entry point, as for the other recipe tests.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { staffTokensToFunctionHost } from './routes.mjs'
import { intakeClient, intakeProducer, intakeRole, reviewFunction, withIntakeProducer } from './stage-casework-preview.mjs'

const recipe = fileURLToPath(new URL('../', import.meta.url))
const preview = fileURLToPath(new URL('../../../../products/platform/examples/service-previews/business-registration/',
  import.meta.url))
const standalone = fileURLToPath(new URL('../../../../products/casework/examples/standalone-decision/casework.yaml',
  import.meta.url))
const yamlModule = process.env.REFERENCE_YAML_MODULE
const issuer = 'https://identity.reference.test:9443'

async function staged(t, { review = true } = {}) {
  const { parse } = await import(pathToFileURL(yamlModule))
  const root = mkdtempSync(join(tmpdir(), 'reference-casework-review-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const copy = join(root, 'preview')
  cpSync(preview, copy, { recursive: true, filter: path => path !== join(preview, 'node_modules') })
  const projected = spawnSync(process.execPath, [join(recipe, 'tests/claim-config.mjs'), yamlModule, copy])
  assert.equal(projected.status, 0, 'Could not prepare the registrar declaration.')
  if (review) {
    const stage = spawnSync(process.execPath, [join(recipe, 'tests/stage-casework-preview.mjs'), yamlModule, copy],
      { encoding: 'utf8' })
    assert.equal(stage.status, 0, stage.stderr)
  }
  const config = join(root, 'input')
  for (const dir of ['app-tls', 'issuer-tls', 'postgres/schema', 'trust', 'browser-passwords', 'session/secrets',
    'session/audit', 'breg/audit', 'breg/runtime', 'casework/audit', 'casework/runtime', 'casework/project',
    'thunderid/bootstrap-secrets', 'thunderid/secrets', 'gateway', 'gateway-checked', 'relay']) {
    mkdirSync(join(config, dir), { recursive: true })
  }
  writeFileSync(join(config, 'trust/postgres-ca.pem'), 'synthetic CA\n')
  const inputs = spawnSync(process.execPath, [join(recipe, 'tests/prepare-inputs.mjs'), 'casework', config, yamlModule,
    join(copy, 'project'), ''], { encoding: 'utf8' })
  assert.equal(inputs.status, 0, inputs.stderr)
  const read = (path, decode = parse) => decode(readFileSync(join(root, path), 'utf8'))
  return read
}

test('the generated intake client fits the issuer\'s certificate reference column', () => {
  // The pinned ThunderID PostgreSQL schema keeps a client's certificate reference in 36 characters.
  assert.equal(intakeClient, `register-business-functions-${intakeRole}`)
  assert.ok(intakeClient.length <= 36, intakeClient)
})

test('the intake producer is the one producer added, for business Records under the decision policy', () => {
  const project = { trustedProducers: { requester: { profile: 'requester', issuer: 'x', subject: 'y' } } }
  const subject = '00000000-0000-4000-8000-000000000301'
  assert.deepEqual(withIntakeProducer(project, { issuer, subject }).trustedProducers, {
    requester: { profile: 'requester', issuer: 'x', subject: 'y' },
    [intakeProducer]: {
      profile: 'requester', issuer, subject, sourceNamespaces: ['businesses'], reviewPolicies: ['decision'],
      retention: { receiptRetentionDays: 30 },
    },
  })
})

test('the review function reads BReg as the registrar and opens a review only as the intake role', {
  skip: !yamlModule,
}, async t => {
  const read = await staged(t)
  const service = read('preview/service.yaml')
  assert.deepEqual(service.functions[reviewFunction], {
    asCaller: ['businesses'],
    asService: { role: intakeRole, products: ['casework'] },
    callers: { page: { roles: ['registrar'] } },
  })
  // The intake role grants one Casework profile and nothing in BReg.
  assert.deepEqual(service.roles[intakeRole], { actorKind: 'service', accessProfiles: { casework: ['requester'] } })
  assert.deepEqual(service.products.casework, { path: 'casework' })
  // The registration function, and so everything that pins it, is unchanged.
  assert.deepEqual(service.functions['register-business'], {
    asCaller: ['businesses'], callers: { page: { roles: ['registrar'] } },
  })

  // The bundle's Casework project is the standalone decision project plus the intake producer.
  const { parse } = await import(pathToFileURL(yamlModule))
  const project = read('preview/casework/casework.yaml')
  const expected = parse(readFileSync(standalone, 'utf8'))
  assert.deepEqual({ ...project, trustedProducers: { requester: project.trustedProducers.requester } }, expected)
  assert.deepEqual(Object.keys(project.trustedProducers).sort(), [intakeProducer, 'requester'].sort())
  assert.match(read(`preview/functions/${reviewFunction}/index.ts`, text => text),
    new RegExp(`defineFunction\\('${reviewFunction}'`, 'u'))
})

test('the Casework profile binds the issuer, Session and Casework to the staged review function', {
  skip: !yamlModule,
}, async t => {
  const read = await staged(t)
  // The identity receipt must bind the exact declaration the bundle and Session serve.
  const declaration = read('preview/service.yaml', text => text)
  assert.equal(read('input/service.yaml', text => text), declaration)
  const session = read('input/session.yaml')
  assert.equal(session.functions.declarationDigest, 'sha256:' + createHash('sha256').update(declaration).digest('hex'))
  assert.deepEqual(Object.keys(session.functions.entries).sort(), ['register-business', reviewFunction].sort())
  assert.deepEqual(staffTokensToFunctionHost(session), [])
  const roles = read('input/service.yaml').roles
  for (const role of ['casework-administrator', 'casework-requester', 'casework-staff', intakeRole]) {
    assert.ok(roles[role], role)
  }
  // Casework admits the generated intake client and trusts it only as the intake producer.
  const runtime = read('input/casework/admin/runtime.yaml')
  assert.ok(runtime.authentication.oidc.issuers.thunderid.allowedClients.includes(intakeClient))
  const producer = read('input/casework/project/casework.yaml').trustedProducers[intakeProducer]
  assert.equal(producer.issuer, issuer)
  assert.deepEqual(producer.sourceNamespaces, ['businesses'])
})

test('a Casework profile without the review function keeps its earlier inputs', { skip: !yamlModule }, async t => {
  const read = await staged(t, { review: false })
  assert.equal(read('input/service.yaml').functions, undefined)
  assert.equal(read('input/casework/project/casework.yaml').trustedProducers[intakeProducer], undefined)
  assert.ok(!read('input/casework/admin/runtime.yaml').authentication.oidc.issuers.thunderid.allowedClients
    .includes(intakeClient))
  assert.deepEqual(Object.keys(read('input/session.yaml').functions.entries), ['register-business'])
})

test('the runner stages the review function only for the Casework profile, before export', () => {
  const runner = readFileSync(join(recipe, 'tests/run-reference.sh'), 'utf8')
  const stage = runner.indexOf('node "$recipe/tests/stage-casework-preview.mjs" "$yaml" "$preview"')
  const exported = runner.indexOf('"$rstack" dev export-preview "$preview" --output "$REGISTRY_FUNCTIONS_BUNDLE"')
  assert.ok(stage >= 0 && stage < exported)
  assert.match(runner.slice(runner.lastIndexOf('if ', stage), stage), /"\$profile" == casework/u)
  // The journey runs after the door proof, against the same host.
  const doors = runner.indexOf('node "$recipe/tests/door-proof.mjs"')
  const journey = runner.indexOf('node "$recipe/tests/review-trace.mjs"')
  assert.ok(doors >= 0 && journey > doors)
})

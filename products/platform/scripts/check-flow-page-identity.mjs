// Run with node --test after building rstack, bregctl, flow, flow-host and registry-session.
// All commands use a disposable office, offline checks and the public test keys.
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { copyFile, cp, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { promisify } from 'node:util'

const { parse, parseAllDocuments } = createRequire(new URL('../../../clients/typescript/package.json', import.meta.url))('yaml')
const exec = promisify(execFile)
const bin = (name, variable) => process.env[variable] ?? resolve(import.meta.dirname, '../../../target/debug', name)
const rstack = bin('rstack', 'RSTACK_BIN')
const flow = bin('flow', 'RSTACK_FLOW_BIN')
const host = bin('flow-host', 'RSTACK_FLOW_HOST_BIN')
const session = bin('registry-session', 'RSTACK_SESSION_BIN')
const env = { ...process.env, RSTACK_FLOW_BIN: flow, RSTACK_BREGCTL_BIN: bin('bregctl', 'RSTACK_BREGCTL_BIN') }
const files = path => new URL(path, import.meta.url)
const yaml = async path => parse(await readFile(path, 'utf8'))
const human = { actorKind: 'human', accessProfiles: { breg: ['read'] } }
const machine = profile => ({ actorKind: 'service', accessProfiles: { flow: [profile] } })
const audience = 'urn:example:flow'
const issuer = 'https://id.example'
const serviceFacts = {
  apiVersion: 'id.registrystack.org/formats/platform/identity-facts/v1', kind: 'PlatformIdentityFacts',
  product: 'flow', issuer, audience, allowedClients: ['operator', 'program'],
  claims: { registry_actor_kind: 'string' },
  accessProfiles: [
    { id: 'inspect', actorKind: 'service', scopes: ['flow:inspect'], requesterClients: ['operator'] },
    { id: 'intake', actorKind: 'service', scopes: ['flow:start'], requesterClients: ['program'] },
  ],
}

async function office(t) {
  const root = await mkdtemp(join(tmpdir(), 'flow-office-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  const file = name => join(root, name)
  const write = (name, value) => writeFile(file(name), JSON.stringify(value))
  await cp(files('../../flow/examples/blank/'), file('requests'), { recursive: true })
  const project = await yaml(file('requests/flow.yaml'))
  const runtime = await yaml(files('../examples/session/runtime.yaml'))
  runtime.callContext = { signingKeyRef: 'secret:file/context.jwk' }
  runtime.modules.push({ id: 'flow', product: 'flow', prefix: '/api/flow/', audience })
  runtime.pages = [{ prefix: '/staff/', signIn: 'staff' }]
  runtime.signIns = {
    staff: { clientId: 'staff-pages', clientSecretRef: 'secret:file/staff-secret', scopes: ['records:read'] },
  }
  const service = {
    apiVersion: 'id.registrystack.org/formats/rstack/service/v1alpha1', kind: 'RStackService',
    service: { manifest: 'manifest.yaml', publicService: 'permits' },
    products: { flow: { projects: { requests: { path: 'requests' } } }, breg: { projects: { permits: { path: 'permits' } } } },
    roles: { officer: human, 'flow-operator': machine('inspect'), 'tax-office': machine('intake') },
  }
  const deployment = {
    apiVersion: 'id.registrystack.org/formats/platform/identity-deployment/v1', kind: 'PlatformIdentityDeployment',
    organizationUnit: { handle: 'town', name: 'Town' }, personAudience: runtime.personAudience,
    sessionApps: [{
      id: 'staff-pages', clientSecretRef: 'secret:env/STAFF_SECRET', origin: runtime.publicOrigin,
      redirectUris: [runtime.publicOrigin + '/auth/callback'], postLogoutRedirectUris: [runtime.publicOrigin + '/signed-out'],
      products: ['breg'], tokenAttributes: ['registry_actor_kind'], roles: ['officer'],
    }],
    users: [{ id: 'first', username: 'first', email: 'first@example.test', passwordRef: 'secret:env/FIRST_PASSWORD', roles: ['officer'] }],
  }
  const register = {
    apiVersion: serviceFacts.apiVersion, kind: serviceFacts.kind,
    product: 'breg', issuer, audience: runtime.personAudience, allowedClients: ['staff-pages'],
    claims: { registry_actor_kind: 'string' }, accessProfiles: [{ id: 'read', scopes: ['records:read'] }],
  }
  const generate = async (out, facts = [register], previous) => {
    await write('requests/flow.yaml', project)
    await write('deployment.yaml', deployment)
    await write('service.yaml', service)
    await write('session.yaml', runtime)
    const args = ['--install-root', file('install'), '--bin-dir', file('bin'), 'identity', 'generate', 'thunderid',
      '--deployment', file('deployment.yaml'), '--session-runtime-config', file('session.yaml'), '--output', file(out)]
    if (previous) args.push('--reuse-keys-from', file(previous))
    for (const product of facts) {
      const name = product.product + '.yaml'
      await write(name, product)
      args.push('--facts', file(name))
    }
    await exec(rstack, args, { env })
    const read = name => yaml(file(out + '/' + name))
    const receipt = await read('identity-receipt.json')
    const resources = parseAllDocuments(await readFile(file(out + '/resources/resources.yaml'), 'utf8')).map(doc => doc.toJS())
    return { receipt, resources, read }
  }
  const check = async (out, clients = {}) => {
    const checked = await exec(session, ['--runtime-config', file(out + '/session.yaml'), 'check', '--identity-receipt',
      file(out + '/identity-receipt.json'), '--format', 'json'], { env })
    assert.equal(JSON.parse(checked.stdout).ok, true)
    const fragment = await yaml(file(out + '/flow-page-calls.yaml'))
    assert.deepEqual(Object.keys(fragment.clients), ['flow-pages'])
    const pkg = file(out + '-package')
    const built = await exec(flow, ['--format', 'json', 'build', file('requests'), '--output', pkg], { env })
    const settings = await yaml(files('../../flow/examples/runtime/runtime.yaml'))
    settings.package = { root: pkg, expectedDigest: JSON.parse(built.stdout).digest }
    settings.service = file('service.yaml')
    settings.auditFile = file('journal')
    settings.authentication = { ...settings.authentication, issuer, audience, ...fragment.authentication }
    settings.clients = { ...clients, ...fragment.clients }
    settings.secretProviders.file = { root }
    await write('runtime.yaml', settings)
    await write('installation.yaml', {
      apiVersion: 'id.registrystack.org/formats/flow/installation/v1alpha1', kind: 'FlowInstallation',
      secretProviders: settings.secretProviders, providers: {}, hooks: {},
    })
    const answer = await exec(host, ['--posture', 'development', '--installation', file('installation.yaml'),
      '--runtime', file('runtime.yaml'), 'check', '--format', 'json'], { env })
    const report = JSON.parse(answer.stdout)
    assert.equal(report.ok, true)
    assert.equal(report.packageCompared, true)
  }
  return { file, service, project, runtime, deployment, register, generate, check }
}

test('adding a page keeps the operator and program clients and their existing permissions', async t => {
  const { file, project, deployment, generate, register, check } = await office(t)
  const keys = '../../../crates/registry-thunderid-tooling/fixtures/identity/keys/'
  await mkdir(file('keys'))
  await copyFile(files(keys + 'case-portal.jwks.json'), file('keys/operator.json'))
  await copyFile(files(keys + 'field-agent.jwks.json'), file('keys/program.json'))
  deployment.clients = [
    { id: 'operator', publicJwksFile: 'keys/operator.json', roles: ['flow-operator'] },
    { id: 'program', publicJwksFile: 'keys/program.json', roles: ['tax-office'] },
  ]
  const callers = { machine: { roles: ['tax-office'] } }
  project.processes.request.callers = callers
  const missingFacts = /identity\.deployment\.unknown-product[\s\S]*flow-operator/
  await assert.rejects(generate('without-facts'), missingFacts)
  const before = await generate('before', [register, serviceFacts])
  callers.page = { roles: ['officer'] }
  await assert.rejects(generate('pages-without-facts'), missingFacts)
  const after = await generate('after', [register, serviceFacts])
  for (const id of ['operator', 'program']) {
    assert.ok(before.receipt.clients[id].sub)
    assert.deepEqual(after.receipt.clients[id], before.receipt.clients[id])
    const grants = result => result.resources.filter(entry => entry.resource_type === 'role' && entry.name === 'Deployment ' + id)
    assert.equal(grants(before).length, 1)
    assert.deepEqual(grants(after), grants(before))
  }
  assert.deepEqual(after.receipt.inputs.facts.flow, before.receipt.inputs.facts.flow)
  await check('after', {
    operator: { role: 'flow-operator', scopes: { 'flow:inspect': 'read-all' } },
    program: { role: 'tax-office', scopes: { 'flow:start': 'start' } },
  })
})

test('the installation example keeps its service roles when a page calls Flow', async t => {
  const { service, project, generate, check } = await office(t)
  const example = await yaml(files('../../flow/examples/installation-v2/service.yaml'))
  Object.assign(service.roles, example.roles)
  project.processes.request.callers = { page: { roles: ['officer'] } }
  await generate('generated')
  await check('generated')
})

test('the page facts do not validate an unknown human profile', async t => {
  const { service, project, generate } = await office(t)
  project.processes.request.callers = { page: { roles: ['officer'] } }
  service.roles.visitor = { actorKind: 'human', accessProfiles: { flow: ['unknown'] } }
  await assert.rejects(generate('generated'), /identity\.deployment\.unknown-profile[\s\S]*visitor/)
})

test('the renewal function and a page can both start a flow', async t => {
  const { service, project, generate, register, check, deployment } = await office(t)
  const guide = await readFile(files('../../../docs/site/src/content/docs/configure/session.mdx'), 'utf8')
  const example = parse(guide.split('### Start through a function')[1].split('```yaml')[1].split('```')[0])
  service.roles = { officer: human, applicant: human, ...example.roles }
  service.functions = example.functions
  deployment.sessionApps[0].roles.push('applicant')
  const client = 'permits-functions-start-renewal'
  project.processes.request.callers = { machine: { roles: ['start-renewal'] }, page: { roles: ['officer'] } }
  const supplied = { ...serviceFacts, allowedClients: [client],
    accessProfiles: [{ id: 'start-renewal', actorKind: 'service', scopes: ['flow:start'] }] }
  const { receipt } = await generate('generated', [register, supplied])
  const binding = receipt.functionBindings.serviceRoles['start-renewal']
  assert.equal(binding.clientId, client)
  assert.deepEqual(binding.products.flow.scopes, ['flow:start'])
  assert.notEqual(binding.clientId, 'flow-pages')
  await check('generated', {
    [client]: { role: 'start-renewal', mayNamePerson: true, scopes: { 'flow:start': 'start' } },
  })
})

test('service clients cannot acquire a page role through a supplied Flow profile', async t => {
  const { project, register, generate } = await office(t)
  const supplied = structuredClone(serviceFacts)
  supplied.accessProfiles[0].scopes.push('flow:role:officer')
  project.processes.request.callers = { page: { roles: ['officer'] } }
  await assert.rejects(generate('generated', [register, supplied]), /identity\.deployment\.role-scope-shared/)
})

async function pageOffice(t, withRegister = false) {
  const officeFiles = await office(t)
  const { file, service, runtime, project, deployment, register } = officeFiles
  await writeFile(file('manifest.yaml'), '')
  service.roles = { officer: { actorKind: 'human' }, claimant: { actorKind: 'human' } }
  const bpmn = await readFile(file('requests/processes/request.bpmn'), 'utf8')
  project.processes.request.callers = { page: { roles: ['officer'] } }
  for (const [id, page] of [['open', {}], ['claim', { roles: ['claimant'] }]]) {
    const process = 'processes/' + id + '.bpmn'
    await writeFile(file('requests/' + process), bpmn.replace('id="request"', 'id="' + id + '"'))
    project.processes[id] = { file: process, callers: { page } }
  }
  if (withRegister) {
    register.allowedClients.push('outside-exchange')
  } else {
    delete service.products.breg
    delete deployment.personAudience
    delete runtime.personAudience
    runtime.modules = runtime.modules.filter(m => m.product === 'flow')
    runtime.signIns.staff.scopes = []
  }
  runtime.signIns.outside = {
    clientId: 'national-id', clientSecretRef: 'secret:file/outside-secret', scopes: [],
    identityProvider: {
      id: 'https://outside.example', jwks: 'https://outside.example/keys',
      authorization: 'https://outside.example/authorize', token: 'https://outside.example/token',
    },
    productTokens: { clientId: 'outside-exchange', signingKeyRef: 'secret:file/outside.jwk', scopes: [] },
  }
  const products = withRegister ? ['breg', 'flow'] : ['flow']
  deployment.sessionApps[0].products = products
  deployment.sessionExchangeClients = [{
    id: 'outside-exchange', identityProvider: 'https://outside.example', products, roles: ['claimant'],
  }]
  return { ...officeFiles, facts: withRegister ? [register] : [] }
}

for (const withRegister of [false, true]) {
  test(withRegister ? 'a register and Flow share sign-ins' : 'an office with only Flow needs no product flags or profiles', async t => {
    const { generate, check, facts, runtime } = await pageOffice(t, withRegister)
    const { receipt, resources, read } = await generate('generated', facts)
    const settings = await read('session.yaml')
    const binding = receipt.sessionExchangeClients['outside-exchange']
    assert.deepEqual(settings.signIns.outside.roles, ['claimant'])
    assert.ok(settings.signIns.staff.scopes.includes('flow:role:officer'))
    assert.deepEqual(binding.audiences, withRegister ? [runtime.personAudience] : [])
    assert.deepEqual(binding.scopes, withRegister ? { [runtime.personAudience]: [] } : {})
    assert.deepEqual(binding.products.flow.scopes, [])
    assert.deepEqual(binding.products.flow.accessProfiles, [])
    assert.deepEqual(receipt.sessionApps['staff-pages'].audiences, withRegister ? [runtime.personAudience, audience] : [audience])
    if (withRegister) {
      assert.equal(receipt.clients['outside-exchange'].exchange, true)
    } else {
      assert.equal(receipt.clients['outside-exchange'], undefined)
      assert.doesNotMatch(JSON.stringify(resources), /outside-exchange|outside\.example/)
    }
    await check('generated')
  })
}

test('listing Flow gives neither kind of sign-in a direct client permission', async t => {
  const { service, generate, facts } = await pageOffice(t)
  for (const name of ['officer', 'claimant']) {
    service.roles[name].accessProfiles = { flow: ['page-calls'] }
    await assert.rejects(generate(name, facts), /identity\.deployment\.client-not-admitted/)
    delete service.roles[name].accessProfiles
  }
})

test('unused human roles and services still need a profile', async t => {
  const { service, generate, facts } = await pageOffice(t)
  service.roles.spare = { actorKind: 'human' }
  await assert.rejects(generate('unused', facts), /Nothing uses this role/)
  service.roles.spare.actorKind = 'service'
  await assert.rejects(generate('service', facts), /accessProfiles/)
})

test('a sign-in still has to list a product', async t => {
  const { deployment, generate, facts } = await pageOffice(t)
  for (const key of ['sessionApps', 'sessionExchangeClients']) {
    deployment[key][0].products = []
    await assert.rejects(generate(key, facts), /products: \[flow\]/)
    deployment[key][0].products = ['flow']
  }
})

test('the documented Flow office passes service check and generates the same settings', async t => {
  const { file, service, project, deployment, generate, check } = await pageOffice(t)
  const guide = await readFile(files('../../../docs/site/src/content/docs/operate/advanced/generate-identity-configuration.mdx'), 'utf8')
  const excerpt = guide.split('### Use Flow without a register')[1].split('### Check Session')[0]
  const [inventory, flows, signIns] = excerpt.split('```yaml').slice(1).map(block => parse(block.split('```')[0]))
  Object.assign(service, inventory)
  Object.assign(project, flows)
  Object.assign(deployment, signIns)
  const first = await generate('example', [])
  const serviceCheck = () => exec(rstack, ['--install-root', file('install'), '--bin-dir', file('bin'),
    'service', 'check', file('service.yaml')], { env })
  await serviceCheck()
  await check('example')
  service.roles.spare = { actorKind: 'human' }
  await writeFile(file('service.yaml'), JSON.stringify(service))
  await assert.rejects(serviceCheck(), /Nothing uses this role/)
  delete service.roles.spare
  const next = await generate('again', [], 'example')
  assert.deepEqual(next.receipt.inputs.publicJwks, first.receipt.inputs.publicJwks)
})

test('an outside sign-in cannot exchange a token for a Flow scope', async t => {
  const { runtime, generate } = await pageOffice(t)
  runtime.signIns.outside.productTokens.scopes = ['flow:start']
  await assert.rejects(generate('direct', []), /identity\.session\.exchange-grant-scopes/)
})

test('a sign-in cannot list Flow when the page module excludes it', async t => {
  const { runtime, generate, facts } = await pageOffice(t, true)
  for (const kind of ['staff', 'outside']) {
    runtime.modules.find(m => m.product === 'flow').signIns = [kind]
    await assert.rejects(generate(kind, facts), /identity\.deployment\.client-not-admitted/)
  }
})

test('an office with only an outside sign-in has no exchange application', async t => {
  const { deployment, runtime, service, project, generate, check } = await pageOffice(t)
  delete runtime.signIns.staff
  runtime.pages = [{ prefix: '/forms/', signIn: 'outside' }]
  delete deployment.sessionApps
  delete deployment.users
  delete service.roles.officer
  project.processes.request.callers = { page: {} }
  const { receipt, resources } = await generate('outside', [])
  assert.deepEqual(Object.keys(receipt.clients), ['flow-pages'])
  assert.doesNotMatch(JSON.stringify(resources), /outside-exchange|outside\.example/)
  await check('outside')
})

test('reuse refuses a local key that no longer agrees with the receipt', async t => {
  const { file, generate } = await pageOffice(t)
  const { receipt } = await generate('before', [])
  receipt.inputs.publicJwks['outside-exchange'] = receipt.inputs.publicJwks['flow-pages']
  await writeFile(file('before/identity-receipt.json'), JSON.stringify(receipt))
  await assert.rejects(generate('after', [], 'before'), /previous Session key differs/)
})

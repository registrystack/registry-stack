// Run with node --test after building rstack, bregctl, flow, flow-host and registry-session.
// All commands use a disposable office, offline checks and the public test keys.
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { chmod, copyFile, cp, mkdir, mkdtemp, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { isDeepStrictEqual, promisify } from 'node:util'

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
  runtime.secretProviders.file.root = root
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
  const generate = async (out, facts = [register], previous, flowRuntime, flags = []) => {
    await write('requests/flow.yaml', project)
    await write('deployment.yaml', deployment)
    await write('service.yaml', service)
    await write('session.yaml', runtime)
    const args = ['--install-root', file('install'), '--bin-dir', file('bin'), 'identity', 'generate', 'thunderid',
      '--deployment', file('deployment.yaml'), '--session-runtime-config', file('session.yaml'), '--output', file(out)]
    if (previous) args.push('--reuse-keys-from', file(previous))
    if (flowRuntime) {
      await write('flow-input.yaml', flowRuntime)
      args.push('--flow-runtime-config', file('flow-input.yaml'))
    }
    for (const product of facts) {
      const name = product.product + '.yaml'
      await write(name, product)
      args.push('--facts', file(name))
    }
    const { stdout, stderr } = await exec(rstack, [...args, ...flags], { env })
    const read = name => yaml(file(out + '/' + name))
    const receipt = await read('identity-receipt.json')
    const resources = parseAllDocuments(await readFile(file(out + '/resources/resources.yaml'), 'utf8')).map(doc => doc.toJS())
    return { receipt, resources, read, stdout, stderr }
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
      apiVersion: 'id.registrystack.org/formats/flow/installation/v1alpha2', kind: 'FlowInstallation', capabilityVersion: 2,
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

test('a program that left the files is named, because ThunderID keeps it', async t => {
  const { file, project, deployment, generate, register } = await office(t)
  const keys = '../../../crates/registry-thunderid-tooling/fixtures/identity/keys/'
  await mkdir(file('keys'))
  await copyFile(files(keys + 'case-portal.jwks.json'), file('keys/operator.json'))
  await copyFile(files(keys + 'field-agent.jwks.json'), file('keys/program.json'))
  const operator = { id: 'operator', publicJwksFile: 'keys/operator.json', roles: ['flow-operator'] }
  deployment.clients = [operator, { id: 'program', publicJwksFile: 'keys/program.json', roles: ['tax-office'] }]
  project.processes.request.callers = { machine: { roles: ['tax-office'] }, page: { roles: ['officer'] } }
  const facts = [register, serviceFacts]
  assert.doesNotMatch((await generate('both', facts)).stdout, /no longer in the files/)
  deployment.clients = [operator]
  const line = 'Client program is no longer in the files. ThunderID keeps it without permissions until you delete it.'
  const without = await generate('without', facts, 'both')
  assert.equal(without.receipt.clients.program, undefined)
  assert.ok(!without.resources.some(entry => entry.name === 'Deployment program'))
  assert.ok(without.stdout.split('\n').includes(line))
  const report = JSON.parse((await generate('report', facts, 'both', undefined, ['--format', 'json'])).stdout)
  assert.deepEqual(report.removedClients, [line])
  assert.doesNotMatch((await generate('later', facts, 'without')).stdout, /no longer in the files/)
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

test('an account with roles: [] has no grant to start an officer flow or read the register', async t => {
  const { project, deployment, generate, check } = await office(t)
  project.processes.request.callers = { page: { roles: ['officer'] } }
  deployment.sessionApps[0].products.push('flow')
  deployment.users.push({ id: 'guest', username: 'guest', email: 'guest@example.test', passwordRef: 'secret:env/GUEST_PASSWORD', roles: [] })
  const { receipt, resources, read } = await generate('mixed')
  const settings = await read('session.yaml')
  const grants = id => resources.filter(r => r.resource_type === 'role' && r.assignments.some(a => a.id === id))
  assert.ok(settings.signIns.staff.scopes.includes('flow:role:officer'))
  assert.match(JSON.stringify(grants(receipt.users.first.sub)), /flow:role:officer/)
  assert.ok(resources.some(r => r.resource_type === 'user' && r.id === receipt.users.guest.sub))
  // Session proves no roles. Flow checks this case in a_resident_cannot_start_a_flow_for_officers.
  assert.deepEqual(grants(receipt.users.guest.sub), [])
  await check('mixed')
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

const publicContext = 'secrets/flow/session-call-context.jwks.json'
const sessionKey = async (file, out) => {
  const settings = await yaml(file(out + '/session.yaml'))
  const reference = settings.callContext?.signingKeyRef
  assert.ok(reference?.startsWith('secret:file/'), 'Session must name a file key')
  const name = reference.slice('secret:file/'.length)
  const root = file(out + '/secrets/session')
  const key = join(root, name)
  assert.equal((await stat(key)).mode & 0o777, 0o600)
  const published = await yaml(file(out + '/' + publicContext))
  assert.ok(published.keys.length === 1 && !('d' in published.keys[0]) && !('priv' in published.keys[0]))
  settings.secretProviders.file.root = root
  const mounted = file(out + '-mounted.yaml')
  await writeFile(mounted, JSON.stringify(settings), { mode: 0o600 })
  const { stdout } = await exec(session, ['--runtime-config', mounted, 'call-context', 'public-jwks'], { env })
  assert.ok(isDeepStrictEqual(JSON.parse(stdout), published), 'Flow must trust the public half of the Session key')
  return key
}

test('a new office gets a dedicated call context key and Flow gets only its public half', async t => {
  const { runtime, generate, file, check } = await pageOffice(t)
  delete runtime.callContext
  const { stdout, stderr, read } = await generate('first', [])
  const key = await sessionKey(file, 'first')
  const settings = await read('session.yaml')
  assert.notEqual(settings.callContext.signingKeyRef, settings.modules[0].pageCalls.signingKeyRef)
  assert.ok(!(stdout + stderr).includes(JSON.parse(await readFile(key, 'utf8')).d), 'private key in the report')
  await check('first')
  await generate('again', [], 'first')
  assert.ok((await readFile(key)).equals(await readFile(await sessionKey(file, 'again'))), 'private key changed')
})

test('the office keeps its existing Session key and a conflicting previous key stops generation', async t => {
  const { file, generate } = await pageOffice(t)
  const make = name => exec(session, ['call-context', 'generate-key', '--output', file(name)], { env })
  await make('context.jwk')
  const original = await readFile(file('context.jwk'))
  await generate('first', [])
  assert.ok(original.equals(await readFile(await sessionKey(file, 'first'))), 'existing key was not reused')
  assert.ok(original.equals(await readFile(file('context.jwk'))), 'input was changed')
  await make('other.jwk')
  await copyFile(file('other.jwk'), file('context.jwk'))
  await assert.rejects(generate('different', [], 'first'), /call-context.*differ/i)
  await assert.rejects(stat(file('different')), { code: 'ENOENT' })
  // After a change of the key, the office puts both halves in the previous files.
  await copyFile(file('other.jwk'), await sessionKey(file, 'first'))
  const { kty, crv, x, y, alg, use, kid } = await yaml(file('other.jwk'))
  await writeFile(file('first/' + publicContext), JSON.stringify({ keys: [{ kty, crv, x, y, alg, use, kid }] }))
  await generate('changed', [], 'first')
  assert.ok((await readFile(file('other.jwk'))).equals(await readFile(await sessionKey(file, 'changed'))))
})

test('inaccessible and invalid keys are never replaced with a fresh key', async t => {
  const { file, generate } = await pageOffice(t)
  const key = file('context.jwk')
  await symlink('absent', key)
  await assert.rejects(generate('broken', []), /call-context/i)
  await rm(key)
  await writeFile(key, 'invalid-key-test-marker', { mode: 0o600 })
  const refused = error => /call-context/i.test(error.stderr) && !error.stderr.includes('invalid-key-test-marker')
  await assert.rejects(generate('malformed', []), refused)
  await chmod(key, 0o000)
  await assert.rejects(generate('unreadable', []), refused)
  await chmod(key, 0o600)
  assert.ok((await readFile(key, 'utf8')) === 'invalid-key-test-marker')
})

test('a missing key or changed public copy in a previous office bundle stops reuse', async t => {
  const { file, generate } = await pageOffice(t)
  await generate('first', [])
  const key = await sessionKey(file, 'first')
  const publicFile = file('first/' + publicContext)
  const original = await readFile(publicFile)
  await writeFile(publicFile, '{"keys":[]}')
  await assert.rejects(generate('mismatch', [], 'first'), /call-context/i)
  await writeFile(publicFile, original)
  await rm(key)
  await assert.rejects(generate('lost', [], 'first'), /call-context/i)
})

test('Session refuses a call context key with mismatched halves or another signing use', async t => {
  const { file, runtime, generate } = await pageOffice(t)
  for (const name of ['context.jwk', 'other.jwk']) {
    await exec(session, ['call-context', 'generate-key', '--output', file(name)], { env })
  }
  const key = await yaml(file('context.jwk'))
  const other = await yaml(file('other.jwk'))
  await writeFile(file('context.jwk'), JSON.stringify({ ...key, d: other.d }))
  await assert.rejects(generate('mixed', []), /call-context/i)
  await writeFile(file('context.jwk'), JSON.stringify(key))
  delete runtime.signIns.staff.clientSecretRef
  runtime.signIns.staff.clientSigningKeyRef = runtime.callContext.signingKeyRef
  await assert.rejects(generate('shared', []), /dedicated call-context/i)
})

test('the completed Flow file keeps every other setting and passes the real host check', async t => {
  const { file, service, project, generate } = await pageOffice(t)
  service.roles['flow-operator'] = machine('inspect')
  await writeFile(file('requests/flow.yaml'), JSON.stringify(project))
  const pkg = file('office-package')
  const built = await exec(flow, ['--format', 'json', 'build', file('requests'), '--output', pkg], { env })
  const runtime = await yaml(files('../../flow/examples/runtime/runtime.yaml'))
  runtime.package = { root: pkg, expectedDigest: JSON.parse(built.stdout).digest }
  runtime.service = file('service.yaml')
  runtime.auditFile = file('journal')
  Object.assign(runtime.authentication, { issuer, audience })
  runtime.clients = { operator: { role: 'flow-operator', scopes: { 'flow:inspect': 'read-all' } } }
  runtime.secretProviders.file = { root: file('out/secrets/flow') }
  const { read } = await generate('out', [], undefined, runtime)
  assert.deepEqual(await yaml(file('flow-input.yaml')), runtime)
  const fragment = await read('flow-page-calls.yaml')
  const completed = await read('flow-runtime.yaml')
  Object.assign(runtime.clients, fragment.clients)
  Object.assign(runtime.authentication, fragment.authentication)
  assert.deepEqual(completed, runtime)
  await writeFile(file('installation.yaml'), JSON.stringify({
    apiVersion: 'id.registrystack.org/formats/flow/installation/v1alpha2', kind: 'FlowInstallation', capabilityVersion: 2,
    secretProviders: runtime.secretProviders, providers: {}, hooks: {},
  }))
  const answer = await exec(host, ['--posture', 'development', '--installation', file('installation.yaml'),
    '--runtime', file('out/flow-runtime.yaml'), 'check', '--format', 'json'], { env })
  assert.equal(JSON.parse(answer.stdout).ok, true)
  const again = await generate('again', [], 'out', completed)
  assert.deepEqual(await again.read('flow-runtime.yaml'), completed)
  assert.doesNotMatch(again.stdout, /Check that authentication\./)

  completed.authentication.issuer = '${OFFICE_ISSUER:?Set the Flow issuer}'
  completed.authentication.audience = 'urn:${OFFICE_TOWN}:flow'
  const variable = await generate('variable', [], 'out', completed)
  assert.deepEqual(await variable.read('flow-runtime.yaml'), completed)
  assert.deepEqual(variable.stdout.split('\n').filter(line => line.startsWith('Check that authentication.')), [
    'Check that authentication.issuer in Flow is ' + issuer + '.',
    'Check that authentication.audience in Flow is ' + audience + '.',
  ])
  const flowEnv = { ...env, OFFICE_ISSUER: issuer, OFFICE_TOWN: 'example' }
  const checked = await exec(host, ['--posture', 'development', '--installation', file('installation.yaml'),
    '--runtime', file('variable/flow-runtime.yaml'), 'check', '--environment', '--format', 'json'], { env: flowEnv })
  assert.equal(JSON.parse(checked.stdout).ok, true)
})

test('a different client or verifier stops before publication and names both public values', async t => {
  const { file, generate } = await pageOffice(t)
  const runtime = await yaml(files('../../flow/examples/runtime/runtime.yaml'))
  runtime.authentication.issuer = issuer
  runtime.clients['flow-pages'] = { pageCalls: false }
  await assert.rejects(generate('wrong', [], undefined, runtime), /pageCalls.*false.*true/)
  await assert.rejects(stat(file('wrong')), { code: 'ENOENT' })
  delete runtime.clients['flow-pages']
  runtime.authentication.callContext = { trustDomain: 'https://other.example' }
  await assert.rejects(generate('other', [], undefined, runtime), /trustDomain.*other\.example.*app\.example/)
  runtime.authentication.callContext.trustDomain = 'https://user:private-marker@other.example'
  await assert.rejects(generate('unsafe', [], undefined, runtime),
    error => /trustDomain/.test(error.stderr) && !error.stderr.includes('private-marker'))
})

test('the runtime argument is optional and expressions stay in the completed copy', async t => {
  const { file, generate } = await pageOffice(t)
  await generate('old', [])
  await assert.rejects(stat(file('old/flow-runtime.yaml')), { code: 'ENOENT' })
  const runtime = await yaml(files('../../flow/examples/runtime/runtime.yaml'))
  runtime.authentication.issuer = issuer
  const { read } = await generate('copy', [], undefined, runtime)
  assert.deepEqual((await read('flow-runtime.yaml')).package, runtime.package)
})

for (const [field, expected] of [['issuer', issuer], ['audience', audience]]) {
  test('only an environment expression for the Flow ' + field + ' needs a reminder', async t => {
    const { generate } = await pageOffice(t)
    const runtime = await yaml(files('../../flow/examples/runtime/runtime.yaml'))
    Object.assign(runtime.authentication, { issuer, audience })
    const expression = '${OFFICE_VALUE:-private-marker}'
    runtime.authentication[field] = expression
    const { read, stdout, stderr } = await generate('copy', [], undefined, runtime)
    assert.equal((await read('flow-runtime.yaml')).authentication[field], expression)
    assert.deepEqual(stdout.split('\n').filter(line => line.startsWith('Check that authentication.')), [
      'Check that authentication.' + field + ' in Flow is ' + expected + '.',
    ])
    assert.doesNotMatch(stdout + stderr, /private-marker|OFFICE_VALUE|\[hidden\]/)
    runtime.authentication.callContext = { trustDomain: expression }
    await assert.rejects(generate('wrong', [], undefined, runtime),
      error => /trustDomain/.test(error.stderr) && !error.stderr.includes('private-marker'))
  })
}

test('a Flow reminder never includes a query from the expected audience', async t => {
  const { runtime, generate } = await pageOffice(t)
  runtime.modules.find(m => m.product === 'flow').audience = 'https://flow.example/jobs?private-marker'
  const input = await yaml(files('../../flow/examples/runtime/runtime.yaml'))
  Object.assign(input.authentication, { issuer, audience: '${OFFICE_AUDIENCE}' })
  const { stdout, stderr } = await generate('copy', [], undefined, input)
  assert.match(stdout, /^Check that authentication\.audience in Flow matches Session\.$/m)
  assert.doesNotMatch(stdout + stderr, /private-marker|OFFICE_AUDIENCE|\[hidden\]/)
})

test('the Flow setup starts by naming the output directory with or without a runtime copy', async t => {
  const { file, generate } = await pageOffice(t)
  const runtime = await yaml(files('../../flow/examples/runtime/runtime.yaml'))
  runtime.authentication.issuer = issuer
  for (const [out, input] of [['first folder', undefined], ['second folder', runtime]]) {
    const { stdout } = await generate(out, [], undefined, input)
    assert.equal(stdout.split('\n')[0], 'The files are in ' + file(out) + '.')
    assert.ok(stdout.includes('Use session.yaml'))
  }
})

test('the Flow issuer, audience and actor must agree before the bundle is written', async t => {
  const { file, generate } = await pageOffice(t)
  const runtime = await yaml(files('../../flow/examples/runtime/runtime.yaml'))
  const check = async (out, auth, expected) => {
    await assert.rejects(generate(out, [], undefined, {
      ...runtime, authentication: { ...runtime.authentication, issuer, ...auth },
    }), expected)
    await assert.rejects(stat(file(out)), { code: 'ENOENT' })
  }
  await check('issuer', { issuer: 'https://other.example' }, /issuer.*other\.example.*id\.example/)
  await check('audience', { audience: 'urn:other' }, /audience.*urn:other.*urn:example:flow/)
  await check('actor', { clientActorKinds: { 'flow-pages': 'human' } }, /actorKind.*human.*service/)
  await check('wrong-key', { callContext: {
    trustDomain: 'https://app.example', jwksSource: { type: 'static', documentRef: 'secret:file/old.json' },
  } }, /documentRef.*old\.json.*session-call-context\.jwks\.json/)
  await check('wrong-role', { actorKind: 'human' }, /actorKind.*human.*service/)
})

test('the generator refuses an incompatible file or an extra grant without printing its contents', async t => {
  const { file, generate } = await pageOffice(t)
  const runtime = await yaml(files('../../flow/examples/runtime/runtime.yaml'))
  runtime.authentication.issuer = issuer
  runtime.clients['flow-pages'] = { role: 'flow-operator' }
  await assert.rejects(generate('role', [], undefined, runtime), /role.*flow-operator.*no such entry/)
  runtime.clients['flow-pages'] = { scopes: { 'flow:start': 'read-all' } }
  await assert.rejects(generate('grant', [], undefined, runtime), /flow:start.*read-all.*start/)
  const hidden = error => !error.stderr.includes('private-marker') && /Flow runtime/.test(error.stderr)
  runtime.clients['flow-pages'] = { 'private-marker': 'private-marker' }
  await assert.rejects(generate('extra', [], undefined, runtime), hidden)
  runtime.kind = 'private-marker'
  await assert.rejects(generate('bad', [], undefined, runtime), hidden)
  await assert.rejects(stat(file('bad')), { code: 'ENOENT' })
})

test('the first page client needs no empty clients block', async t => {
  const { generate } = await pageOffice(t)
  const runtime = await yaml(files('../../flow/examples/runtime/runtime.yaml'))
  runtime.authentication.issuer = issuer
  delete runtime.clients
  const { read } = await generate('first-client', [], undefined, runtime)
  assert.deepEqual((await read('flow-runtime.yaml')).clients, (await read('flow-page-calls.yaml')).clients)
})

test('a missing key on the generating machine is announced with the way to keep the server key', async t => {
  const { generate } = await pageOffice(t)
  const { stdout } = await generate('first', [])
  assert.match(stdout, /^New signing key made for Session\. If Session already has one, run again with --reuse-keys-from <previous-directory>\.$/m)
  for (const id of ['flow-pages', 'outside-exchange']) {
    assert.ok(stdout.includes('New signing key made for ' + id + '.'))
  }
  assert.match(stdout, /flow-page-calls\.yaml/)
  assert.doesNotMatch(stdout, /flow-runtime\.yaml|Wrote |Resource servers|STAFF_SECRET|FIRST_PASSWORD|\.jwk\b|secret:/)
  const next = await generate('kept', [], 'first')
  assert.match(next.stdout, /^Signing key kept\.$/m)
  for (const id of ['flow-pages', 'outside-exchange']) {
    assert.ok(next.stdout.includes('Signing key kept for ' + id + '.'))
  }
  assert.doesNotMatch(next.stdout, /New signing key|--reuse-keys-from/)
})

test('an existing Session key and new client keys are reported separately beside the remaining steps', async t => {
  const { file, generate } = await pageOffice(t)
  await exec(session, ['call-context', 'generate-key', '--output', file('context.jwk')], { env })
  const runtime = await yaml(files('../../flow/examples/runtime/runtime.yaml'))
  runtime.authentication.issuer = issuer
  const { stdout } = await generate('complete', [], undefined, runtime)
  assert.match(stdout, /^Signing key kept\.$/m)
  assert.match(stdout, /New signing key made for flow-pages\./)
  assert.match(stdout, /--reuse-keys-from <previous-directory>/)
  for (const word of ['ThunderID', 'thunderid bootstrap --defaults', 'registry-schema/',
    'identity-receipt.json', 'session.yaml', 'secrets/session',
    'flow-runtime.yaml', 'secrets/flow/session-call-context.jwks.json', 'check']) {
    assert.ok(stdout.includes(word), 'missing step for ' + word)
  }
  assert.doesNotMatch(stdout, /flow-page-calls\.yaml|New signing key made for Session|context\.jwk\b|secret:/)
  assert.ok(stdout.trim().split('\n').every(line => line.length <= 120))
})

test('a requested rotation is distinct from a new office and the JSON report stays machine-readable', async t => {
  const { generate } = await pageOffice(t)
  const { stdout } = await generate('first', [], undefined, undefined, ['--format', 'json'])
  const report = JSON.parse(stdout)
  assert.equal(report.ok, true)
  assert.ok(report.files.includes('flow-page-calls.yaml'))
  assert.ok(report.exchangeGrants.length > 0)
  assert.doesNotMatch(stdout, /signing_keys|New signing key|--reuse-keys-from|STAFF_SECRET|FIRST_PASSWORD/)
  const next = await generate('second', [], 'first', undefined, ['--rotate-function-key', 'flow-pages'])
  assert.match(next.stdout, /^Signing key rotated for flow-pages\.$/m)
  assert.match(next.stdout, /^Signing key kept for outside-exchange\.$/m)
  assert.doesNotMatch(next.stdout, /New signing key|--reuse-keys-from/)
})

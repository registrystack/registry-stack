import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { applyClaimSession, claimFunctionIdentity, issuerService } from './claim-config.mjs'

test('claimant exchange selects only the BReg audience and claimant function', () => {
  const businesses = { id: 'businesses', product: 'breg', audience: 'person', signIns: ['registrar'] }
  const registrar = { clientId: 'business-registrar' }
  const session = {
    personAudience: 'urn:example:business-register',
    modules: [businesses, { id: 'other', product: 'casework', audience: 'urn:example:other', signIns: ['registrar'] }],
    signIns: { registrar },
    pages: [{ prefix: '/apply/', signIn: 'registrar', upstream: { cluster: 'pages', prefixRewrite: '/' } }],
    functions: { entries: { 'register-business': { callers: { page: { signIns: ['registrar'], roles: ['registrar'] } } } } },
  }
  applyClaimSession(session)
  assert.deepEqual(session.modules.map(module => module.signIns), [['registrar', 'business-claimant'], ['registrar']])
  assert.equal(session.signIns.registrar, registrar)
  assert.equal(session.pages.find(page => page.signIn === 'business-claimant')?.prefix, '/claim/')
  assert.deepEqual(session.signIns['business-claimant'].productTokens, {
    clientId: 'business-claimant', signingKeyRef: 'secret:file/claimant-exchange.jwk', scopes: [],
  })
  assert.notEqual(session.signIns['business-claimant'].clientId, 'business-claimant')
  assert.deepEqual(session.functions.entries['claim-business'].callers.page, {
    signIns: ['business-claimant'], roles: ['claimant'],
  })
  assert.deepEqual(session.signIns['business-claimant'].roles, ['claimant'])
  assert.equal(session.personRoles?.claimant, undefined)
  assert.deepEqual(session.signIns['business-claimant'].scopes, [])
  assert.deepEqual(session.functions.entries['register-business'].callers.page.signIns, ['registrar'])
})

test('the reference runner generates both private Session keys before assembling the gateway', async () => {
  const runner = await readFile(new URL('run-reference.sh', import.meta.url), 'utf8')
  const generation = runner.indexOf('--session-runtime-config')
  const install = runner.indexOf('/secrets/session/')
  const gateway = runner.indexOf('gateway envoy --posture')
  assert.ok(generation >= 0 && generation < install && install < gateway)
  const check = runner.indexOf('check --posture production --identity-receipt "$function_identity"')
  const receipt = runner.indexOf('install -m 0600 "$function_identity" "$REFERENCE_CONFIG/thunderid/identity-receipt.json"')
  assert.ok(check > generation && receipt > check && gateway > receipt)
})

test('the claim runner stages the Session public key set with the BReg serving copy', async () => {
  const runner = await readFile(new URL('run-reference.sh', import.meta.url), 'utf8')
  const claimed = runner.indexOf('if "$claim"; then breg_secrets+=(call-context-jwks); fi')
  const staged = runner.indexOf('bash "$recipe/stage-runtime.sh" "$REFERENCE_CONFIG" breg "${breg_secrets[@]}"')
  assert.ok(claimed >= 0 && claimed < staged)
})

test('the external app binding preserves the generated identity and checks its projection', () => {
  const declaration = JSON.stringify({ functions: {
    'claim-business': {
      callers: { page: { roles: ['claimant'] } },
      asService: { role: 'claim-service', products: ['businesses'] },
    },
  }, roles: {
    claimant: { actorKind: 'human', accessProfiles: { breg: ['business-claimant'] } },
    registrar: { actorKind: 'human', accessProfiles: { breg: ['business-registrar'] } },
  } })
  const projected = JSON.stringify(issuerService(JSON.parse(declaration)))
  assert.deepEqual(JSON.parse(projected).functions['claim-business'], {
    callers: {}, asService: { role: 'claim-service', products: ['businesses'] },
  })
  assert.deepEqual(JSON.parse(declaration).functions['claim-business'].callers.page.roles, ['claimant'])
  const digest = value => 'sha256:' + createHash('sha256').update(value).digest('hex')
  const session = {
    personAudience: 'urn:example:business-register',
    signIns: { 'business-claimant': {
      roles: ['claimant'], clientId: 'business-claimant-pages',
      productTokens: { signingKeyRef: 'secret:file/claimant-exchange.jwk' },
    } },
  }
  const issuerSession = structuredClone(session)
  issuerSession.signIns['business-claimant'].roles = []
  const issuerText = JSON.stringify(issuerSession)
  const servingText = JSON.stringify(session)
  const receipt = {
    inputs: { service: { digest: digest(projected) }, sessionRuntime: { digest: digest(issuerText) } },
    clients: { 'business-claimant': { signingKeyRef: 'secret:file/claimant-exchange.jwk' } },
    sessionApps: { 'business-registrar': { roles: ['registrar'] } },
    sessionExchangeClients: {
      'business-claimant': {
        roles: [],
        products: {
          breg: {
            kind: 'breg', accessProfiles: [], audience: 'urn:example:business-register', scopes: [],
          },
        },
        audiences: ['urn:example:business-register'],
        scopes: { 'urn:example:business-register': [] },
      },
    },
  }
  const project = (runtime, input = receipt, rendered = issuerText, service = projected) =>
    claimFunctionIdentity(input, runtime, rendered, declaration, service, JSON.parse)
  const result = project(servingText)
  assert.equal(result.inputs.sessionRuntime.digest, digest(servingText))
  assert.equal(receipt.inputs.sessionRuntime.digest, digest(issuerText))
  assert.throws(() => project(servingText, receipt, issuerText + '\n'), /Session projection/)
  assert.throws(() => project(JSON.stringify({ ...session, publicOrigin: 'https://other.invalid' })), /Session projection/)
  assert.equal(result.inputs.service.digest, digest(declaration))
  assert.equal(result.clients, receipt.clients)
  assert.equal(result.sessionApps, receipt.sessionApps)
  assert.deepEqual(result.sessionExchangeClients['business-claimant'], {
    roles: ['claimant'],
    products: receipt.sessionExchangeClients['business-claimant'].products,
    audiences: ['urn:example:business-register'],
    scopes: { 'urn:example:business-register': [] },
  })
  assert.deepEqual(receipt.sessionExchangeClients['business-claimant'].roles, [])
  const other = structuredClone(session)
  other.signIns['business-claimant'].roles = ['registrar']
  assert.throws(() => project(JSON.stringify(other)), /claimant exchange/)
  assert.throws(() => project(servingText, receipt, issuerText, '{}'), /projection/)
  assert.throws(
    () => project(servingText, { ...receipt, sessionExchangeClients: {} }),
    /claimant exchange/,
  )
})

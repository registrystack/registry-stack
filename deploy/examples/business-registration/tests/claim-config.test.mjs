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
    functions: { entries: { 'register-business': { callers: { page: { signIns: ['registrar'] } } } } },
  }
  applyClaimSession(session)
  assert.deepEqual(session.modules.map(module => module.signIns), [['registrar', 'business-claimant'], ['registrar']])
  assert.equal(session.signIns.registrar, registrar)
  assert.equal(session.pages.find(page => page.signIn === 'business-claimant')?.prefix, '/claim/')
  assert.deepEqual(session.signIns['business-claimant'].productTokens, {
    clientId: 'business-claimant', signingKeyRef: 'secret:file/claimant-exchange.jwk', scopes: [],
  })
  assert.notEqual(session.signIns['business-claimant'].clientId, 'business-claimant')
  assert.deepEqual(session.functions.entries['claim-business'].callers.page.signIns, ['business-claimant'])
  assert.deepEqual(session.functions.entries['register-business'].callers.page.signIns, ['registrar'])
})

test('the reference runner generates both private Session keys before assembling the gateway', async () => {
  const runner = await readFile(new URL('run-reference.sh', import.meta.url), 'utf8')
  const generation = runner.indexOf('--session-runtime-config')
  const install = runner.indexOf('/secrets/session/')
  const gateway = runner.indexOf('gateway envoy --posture')
  assert.ok(generation >= 0 && generation < install && install < gateway)
})

test('the claim runner stages the Session public key set with the BReg serving copy', async () => {
  const runner = await readFile(new URL('run-reference.sh', import.meta.url), 'utf8')
  const claimed = runner.indexOf('if "$claim"; then breg_secrets+=(call-context-jwks); fi')
  const staged = runner.indexOf('bash "$recipe/stage-runtime.sh" "$REFERENCE_CONFIG" breg "${breg_secrets[@]}"')
  assert.ok(claimed >= 0 && claimed < staged)
})

test('the external app binding preserves the generated identity and checks its projection', () => {
  const declaration = JSON.stringify({ roles: {
    claimant: { actorKind: 'human', accessProfiles: { breg: ['business-claimant'] } },
    registrar: { actorKind: 'human', accessProfiles: { breg: ['business-registrar'] } },
  } })
  const projected = JSON.stringify(issuerService(JSON.parse(declaration)))
  const digest = value => 'sha256:' + createHash('sha256').update(value).digest('hex')
  const session = {
    personAudience: 'urn:example:business-register',
    signIns: { 'business-claimant': {
      clientId: 'business-claimant-pages',
      productTokens: { signingKeyRef: 'secret:file/claimant-exchange.jwk' },
    } },
  }
  const receipt = {
    inputs: { service: { digest: digest(projected) } },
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
  const result = claimFunctionIdentity(receipt, session, declaration, projected, JSON.parse)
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
  assert.throws(() => claimFunctionIdentity(receipt, session, declaration, '{}', JSON.parse), /projection/)
  assert.throws(
    () => claimFunctionIdentity({ ...receipt, sessionExchangeClients: {} }, session, declaration, projected, JSON.parse),
    /claimant exchange/,
  )
})

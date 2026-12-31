import assert from 'node:assert/strict'
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { join } from 'node:path'

// Use the same binaries as the eSignet journey. Nothing in the input Session
// file grants a role, and no product permission is requested in the exchange.
export async function checkExternalSessionRoles({ scratch, rstack, globalFlags, env, execute }) {
  const { parse } = createRequire(new URL('../../../clients/typescript/package.json', import.meta.url))('yaml')
  const root = join(scratch, 'external-roles')
  await mkdir(root, { mode: 0o700 })
  const file = name => join(root, name)
  const write = (name, value) => writeFile(file(name), JSON.stringify(value))
  const session = parse(await readFile(new URL('../examples/session/runtime.yaml', import.meta.url), 'utf8'))
  const provider = 'https://claimant.example'
  const client = 'citizen-exchange'
  Object.assign(session.signIns.citizen, {
    identityProvider: {
      id: provider, authorization: provider + '/authorize', token: provider + '/token', jwks: provider + '/keys',
    },
    productTokens: { clientId: client, signingKeyRef: 'secret:file/citizen-exchange.jwk', scopes: [] },
  })
  session.signIns.staff = {
    clientId: 'staff-pages', clientSecretRef: 'secret:file/staff-secret', scopes: ['records:read'],
  }
  session.pages.push({ prefix: '/staff/', signIn: 'staff' })
  await write('session.yaml', session)
  await write('service.yaml', {
    apiVersion: 'id.registrystack.org/formats/rstack/service/v1alpha1', kind: 'RStackService',
    roles: {
      claimant: { actorKind: 'human', accessProfiles: { breg: ['read'] } },
      officer: { actorKind: 'human', accessProfiles: { breg: ['read'] } },
    },
  })
  await write('deployment.yaml', {
    apiVersion: 'id.registrystack.org/formats/platform/identity-deployment/v1', kind: 'PlatformIdentityDeployment',
    organizationUnit: { handle: 'town', name: 'Town' }, personAudience: session.personAudience,
    sessionExchangeClients: [{ id: client, identityProvider: provider, products: ['breg'], roles: ['claimant'] }],
    sessionApps: [{
      id: 'staff-pages', clientSecretRef: 'secret:env/STAFF_SECRET', origin: session.publicOrigin,
      redirectUris: [session.publicOrigin + '/auth/callback'], postLogoutRedirectUris: [session.publicOrigin + '/signed-out'],
      products: ['breg'], tokenAttributes: ['registry_actor_kind'], roles: ['officer'],
    }],
    users: [{ id: 'first', username: 'first', email: 'first@example.test', passwordRef: 'secret:env/FIRST_PASSWORD', roles: ['officer'] }],
  })
  await write('facts.yaml', {
    apiVersion: 'id.registrystack.org/formats/platform/identity-facts/v1', kind: 'PlatformIdentityFacts',
    product: 'breg', issuer: session.issuer.id, audience: session.personAudience, allowedClients: [client, 'staff-pages'],
    claims: { registry_actor_kind: 'string' },
    accessProfiles: [{ id: 'read', scopes: ['records:read'], requesterClients: [client, 'staff-pages'] }],
  })
  await execute(rstack, [...globalFlags, 'identity', 'generate', 'thunderid', '--deployment', file('deployment.yaml'),
    '--facts', file('facts.yaml'), '--session-runtime-config', file('session.yaml'), '--output', file('generated')], { env })
  const runtime = file('generated/session.yaml')
  const receipt = file('generated/identity-receipt.json')
  const check = identity => execute(env.RSTACK_SESSION_BIN,
    ['--runtime-config', runtime, 'check', '--identity-receipt', identity, '--format', 'json'], { env })
  const settings = parse(await readFile(runtime, 'utf8'))
  const identity = JSON.parse(await readFile(receipt, 'utf8'))
  const exchange = identity.sessionExchangeClients[client]
  assert.equal(settings.signIns.staff.roles, undefined)
  assert.deepEqual(settings.signIns.citizen.roles, ['claimant'])
  assert.deepEqual(settings.signIns.citizen.roles, exchange.roles)
  assert.deepEqual(exchange.scopes[session.personAudience], [])
  assert.deepEqual(exchange.products.breg.accessProfiles, [])
  assert.equal(JSON.parse((await check(receipt)).stdout).ok, true)

  exchange.roles = ['reviewer']
  await write('different.json', identity)
  await assert.rejects(check(file('different.json')), error => {
    assert.equal(error.code, 1)
    assert.deepEqual(JSON.parse(error.stdout).diagnostics.map(d => d.code),
      ['platform.session-check.exchange-roles-mismatch'])
    return true
  })
}

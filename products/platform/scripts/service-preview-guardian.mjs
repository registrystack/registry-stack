import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { copyFile, mkdir, readFile, writeFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'

import { stagePreviewClient } from './prepare-service-preview-locks.mjs'

const guardian = new URL('../../breg/examples/guardian-for-child/', import.meta.url)
const starter = new URL('../../documents/examples/development-starter/', import.meta.url)
const preview = new URL('../examples/service-previews/business-registration/', import.meta.url)

const readDocument = `import { defineFunction } from '../../generated/server.js'
import { RegistryError } from '@registrystack/client/core'

export default defineFunction('read-document', async (request, ctx) => {
  if (ctx.caller.kind !== 'person') return new Response(null, { status: 403 })
  const documentId = new URL(request.url).searchParams.get('documentId') ?? ''
  try {
    const { data } = await ctx.asCaller.documents.call('readDocument', { path: { documentId } })
    return Response.json({ id: data.id, party: data.party })
  } catch (error) {
    if (error instanceof RegistryError && error.status === 404 && error.code === 'resource.not-found') {
      return Response.json({ code: error.code }, { status: error.status })
    }
    throw error
  }
})
`

function replace(source, anchor, content) {
  const result = source.replace(anchor, content)
  assert.notEqual(result, source, `Guardian preview fixture no longer matches ${anchor}`)
  return result
}

export async function stageGuardianPreview(project, archive) {
  const register = await readFile(new URL('registry.yaml', guardian), 'utf8')
  const documents = await readFile(new URL('documents.yaml', starter), 'utf8')
  const service = await readFile(new URL('service.yaml', starter), 'utf8')
  const dev = await readFile(new URL('dev.yaml', starter), 'utf8')
  // A browser preview takes its products from service.yaml. Session selects
  // the register by audience, while the document policy names its local ID.
  const plan = replace(dev, /\nissuer: .*\naudiences:\n/u, `
issuer: run
audiences:
  civil-register: urn:test:register
`)
  const stagedRegister = replace(
    register, '\naccessProfiles:\n', `
accessProfiles:
  checker:
    actorKind: service
    principalClaim: sub
    requesterClients: [check-client]
    requiredScopes: [mandates:verify]
    permissions:
      mandateChecks: [guardianship]
`,
  )
  const files = {
    'registry/registry.yaml': stagedRegister,
    'documents/documents.yaml': replace(documents, '  citizen-delivery:\n', `  citizen-delivery:
    representation:
      register: civil-register
      mandateSources: [guardianship]
      representativeProfiles: [citizen]
`),
    'manifest.yaml': `public_services:
  - id: guardian-for-child
    title: Read a child's document
`,
    'service.yaml': replace(service, '\nproducts:\n  documents:\n    path: .\nroles:\n', `
service:
  manifest: manifest.yaml
  publicService: guardian-for-child
products:
  breg:
    projects:
      civil-register:
        path: registry
  documents:
    path: documents
ui:
  project: web
  output: dist
functions:
  read-document:
    asCaller: [documents]
    callers:
      page:
        roles: [guardian]
roles:
  registrar:
    actorKind: human
    accessProfiles:
      breg: [registrar]
  guardian:
    actorKind: human
    accessProfiles:
      breg: [guardian]
  checker:
    actorKind: service
    accessProfiles:
      breg: [checker]
`),
    'dev.yaml': replace(plan, '\npeople:\n', `
people:
  registrar:
    subject: synthetic-registrar
    client: registry-portal
    roles: [registrar]
  guardian:
    subject: synthetic-guardian
    client: citizen-portal
    roles: [guardian, citizen]
  checker:
    subject: service
    client: check-client
    roles: [checker]
`).trimEnd() + `
preview:
  page: /
  actors:
    guardian:
      breg:
        get: [/v1/acting-for/parties]
`,
    'web/public/index.html': '<!doctype html><html lang="en"><title>Guardian documents</title><h1>Guardian documents</h1></html>',
    'web/src/page.ts': 'export {}\n',
    'functions/read-document/index.ts': readDocument,
  }
  for (const [name, content] of Object.entries(files)) {
    const path = join(project, name)
    await mkdir(dirname(path), { recursive: true })
    await writeFile(path, content)
  }
  await mkdir(join(project, 'registry/tests'), { recursive: true })
  await copyFile(new URL('tests/journeys.yaml', guardian), join(project, 'registry/tests/journeys.yaml'))
  await copyFile(new URL('dev-journeys.yaml', starter), join(project, 'dev-journeys.yaml'))
  for (const name of ['package.json', 'package-lock.json']) {
    await copyFile(new URL(name, preview), join(project, name))
  }
  await stagePreviewClient(project, archive, { pin: true })
}

// Only the step name can reach the hosted probe report. Child errors, browser
// exceptions and assertion diffs can contain credentials or run-private paths.
export async function guardianStep(name, action) {
  try {
    return await action()
  } catch {
    throw new Error(`Guardian preview failed during ${name}.`)
  }
}

async function productAuth(dev, run, loopback, alias, product) {
  const origin = loopback(run.products[product])
  const token = await dev('token', run.run_id, '--as', alias)
  const credential = token.credentials.find(entry => entry.product === product)
  const header = await readFile(credential.header_file, 'utf8')
  const authorization = /^Authorization: (Bearer \S+)\n$/u.exec(header)?.[1]
  assert.ok(authorization)
  return { origin, authorization }
}

async function productWriter(dev, run, loopback, alias, product) {
  const { origin, authorization } = await productAuth(dev, run, loopback, alias, product)
  const write = async (path, body, etag) => {
    const response = await fetch(new URL(path, origin), {
      method: etag ? 'PATCH' : 'POST',
      headers: {
        Authorization: authorization,
        'Idempotency-Key': randomUUID(),
        'Content-Type': etag ? 'application/json-patch+json' : 'application/json',
        ...(etag && { 'If-Match': etag }),
      },
      body: JSON.stringify(body),
      redirect: 'error',
      signal: AbortSignal.timeout(8_000),
    })
    assert.equal(response.status, etag ? 200 : 201)
    return response
  }
  return Object.assign(write, { authorization })
}

function tokenIssuer(authorization) {
  const { iss } = JSON.parse(Buffer.from(authorization.split('.')[1], 'base64url').toString('utf8'))
  assert.ok(typeof iss === 'string' && iss)
  return iss
}

export async function prepareGuardianDocument(dev, run, loopback) {
  await guardianStep('disclosure check', async () => {
    const manifest = await readFile(join(dirname(run.logs), 'application-preview', 'manifest.json'), 'utf8')
    const published = JSON.stringify([run, JSON.parse(manifest)])
    assert.ok(!/"(?:key_file|privateKeyRef|signingKeyRef|kty|mandateChecks|callContext)"/u.test(published))
    assert.ok(!/secret:file\/|documents-mandate-civil-register-key|session-call-context-(?:key|jwks)/u.test(published))
  })
  const registrar = await guardianStep('registrar token', () =>
    productWriter(dev, run, loopback, 'registrar', 'breg'))
  const party = await guardianStep('child registration', async () => {
    const response = await registrar('/v1/records/persons?accessProfile=registrar', {
      data: { fullName: 'Child One', birthDate: '2018-04-12' },
    })
    const { recordId } = (await response.json()).data
    assert.ok(recordId)
    return recordId
  })
  const revoke = await guardianStep('guardianship registration', async () => {
    const response = await registrar('/v1/records/guardianships?accessProfile=registrar', {
      data: {
        person: party, guardianPrincipal: 'synthetic-guardian', active: true,
        validFrom: '2020-01-01T00:00:00Z', validUntil: '2036-04-12T00:00:00Z',
      },
    })
    const { recordId } = (await response.json()).data
    const etag = response.headers.get('ETag')
    assert.ok(recordId && etag)
    const path = `/v1/records/guardianships/${recordId}?accessProfile=registrar`
    return async () => {
      const revoked = await registrar(path, [
        { op: 'replace', path: '/data/active', value: false },
      ], etag)
      const revokedEtag = revoked.headers.get('ETag')
      assert.ok(revokedEtag && revokedEtag !== etag)
    }
  })
  const documentId = await guardianStep('document reservation', async () => {
    const reader = await productWriter(dev, run, loopback, 'reader', 'documents')
    const response = await reader('/v1/documents', {
      // The citizen's sign-in subject and the child's register UUID are separate identifiers.
      policyId: 'citizen-delivery', party,
      custodian: { signInIssuer: tokenIssuer(reader.authorization), subject: 'starter-citizen' },
      mediaType: 'application/pdf', length: 16, expectedDigest: 'sha256:' + 'a'.repeat(64),
    })
    const { id, party: reservedParty } = (await response.json()).document
    assert.ok(typeof id === 'string' && id)
    assert.equal(reservedParty, party)
    return id
  })
  return { party, documentId, revoke }
}

export async function checkGuardianReads(page, { party, documentId, revoke }, wait) {
  const get = path => page.evaluate(async path => {
    const response = await fetch(path, {
      headers: { 'Registry-Client': 'page' },
      cache: 'no-store',
      redirect: 'error',
      signal: AbortSignal.timeout(8_000),
    })
    return { status: response.status, body: await response.json() }
  }, path)
  const actingFor = await guardianStep('parties list', async () => {
    const { status, body } = await get('/registry/civil-register/v1/acting-for/parties')
    assert.equal(status, 200)
    assert.ok(typeof body.register === 'string' && body.register)
    const child = body.parties.find(item => item.party === party)
    assert.ok(child)
    return { register: body.register, party: child.party }
  })
  const choice = method => page.evaluate(async ({ method, actingFor }) => {
    const response = await fetch('/session/acting-for', {
      method,
      headers: { 'Registry-Client': 'page', 'Content-Type': 'application/json' },
      body: method === 'PUT' ? JSON.stringify(actingFor) : undefined,
      redirect: 'error',
      signal: AbortSignal.timeout(8_000),
    })
    return response.status
  }, { method, actingFor })
  const confirmChoice = async () => {
    const me = await get('/session/me')
    assert.equal(me.status, 200)
    assert.deepEqual(me.body.actingFor, actingFor)
  }
  const read = () => get('/api/functions/read-document?documentId=' + encodeURIComponent(documentId))
  await guardianStep('party choice', async () => assert.equal(await choice('PUT'), 204))
  try {
    await guardianStep('choice confirmation', confirmChoice)
    await guardianStep('represented read', async () => {
      assert.deepEqual(await read(), { status: 200, body: { id: documentId, party } })
    })
    await guardianStep('revocation', revoke)
    await guardianStep('revoked read', async () => {
      await wait(60_000)
      assert.deepEqual(await read(), { status: 404, body: { code: 'resource.not-found' } })
      // Losing the choice can also hide the document, and clearing an empty choice succeeds.
      await confirmChoice()
    })
  } finally {
    await guardianStep('clearing the choice', async () => assert.equal(await choice('DELETE'), 204))
  }
}

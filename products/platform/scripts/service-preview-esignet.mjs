import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'

import { removeClaimAssets } from '../../../deploy/examples/business-registration/tests/claim-config.mjs'

const signingKey = 'clientSigningKeyRef: secret:file/external-sign-in-key'
const applicantSigningKey = 'clientSigningKeyRef: secret:file/applicant-external-sign-in-key'
const exchangeClient = 'clientId: business-registrar'
const applicantExchangeClient = 'clientId: business-applicant'
const registrarProvider = 'https://registrar-id.example.invalid'
const applicantProvider = 'https://applicant-id.example.invalid'
const authoredApplicantId = 'authored-other-applicant'
const applicantJourneySteps = `      - id: registrar-seeds-pairwise-application
        product: breg
        as: registrar
        method: POST
        path: /v1/records/applications
        headers:
          Idempotency-Key: seed-pairwise-application
        body:
          data:
            applicantSubject: "{{run.signInSubject.external-applicant.applicant}}"
            applicantId: ${authoredApplicantId}
            label: Pairwise-bound application
        expect:
          status: 201
      - id: registrar-seeds-authored-applicant-data
        product: breg
        as: registrar
        method: POST
        path: /v1/records/applications
        headers:
          Idempotency-Key: seed-authored-applicant-data
        body:
          data:
            applicantSubject: different-pairwise-owner
            applicantId: "{{run.signInSubject.external-applicant.applicant}}"
            label: Authored applicant_id data must not authorize
        expect:
          status: 201
`
const sessionFixture = service => `apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1
kind: PlatformSessionRuntimeConfig
personAudience: urn:example:business-register
modules:
  - id: business-records
    product: breg
    prefix: /local-records/
    audience: person
    signIns: [external-registrar]
    upstream:
      cluster: registry
      prefixRewrite: /v1/
  - id: applicant-records
    product: breg
    prefix: /applicant-records/
    audience: person
    signIns: [external-applicant]
    upstream:
      cluster: registry
      prefixRewrite: /v1/
pages:
  - prefix: /
    signIn: external-registrar
  - prefix: /applicant.html
    signIn: external-applicant
functions:
  serviceId: register-business
  declarationDigest: "sha256:${createHash('sha256').update(service).digest('hex')}"
  entries:
    register-business:
      prefix: /api/functions/register-business
      callers:
        page:
          signIns: [external-registrar]
      asCaller:
        - product: businesses
          module: business-records
signIns:
  external-registrar:
    clientId: registration-pages
    ${signingKey}
    scopes: []
    identityProvider:
      id: ${registrarProvider}
      authorization: ${registrarProvider}/authorize
      token: ${registrarProvider}/token
      jwks: ${registrarProvider}/jwks
    productTokens:
      ${exchangeClient}
      signingKeyRef: secret:file/product-exchange-key
      scopes: [registry:business:register]
  external-applicant:
    clientId: applicant-pages
    ${applicantSigningKey}
    scopes: []
    identityProvider:
      id: ${applicantProvider}
      authorization: ${applicantProvider}/authorize
      token: ${applicantProvider}/token
      jwks: ${applicantProvider}/jwks
    productTokens:
      ${applicantExchangeClient}
      signingKeyRef: secret:file/applicant-product-exchange-key
      scopes: [registry:business:apply]
me:
  claims: [sub]
`

export async function stageEsignetPreview(project, replaceIn) {
  const service = join(project, 'service.yaml')
  await removeClaimAssets(project)
  await replaceIn(service, '\nfunctions:\n', '\nsession: session.yaml\nfunctions:\n')
  await replaceIn(service, `  claim-business:
    asService:
      role: claim-service
      products: [businesses]
    callers:
      page:
        roles: [claimant]
roles:
  claimant:
    actorKind: human
    accessProfiles:
      breg: [business-claimant]
  claim-service:
    actorKind: service
    accessProfiles:
      breg: [business-claim-service]
  registrar:
`, `roles:
  applicant:
    actorKind: human
    accessProfiles:
      breg: [business-applicant]
  registrar:
`)
  const registry = join(project, 'project', 'registry.yaml')
  await replaceIn(registry, `  business-claim-membership:
`, `  application:
    route: applications
    primaryDataset: businesses
    mutationMode: mutable
    display:
      label: Application
      description: One application bound to its verified applicant.
    fields:
      - id: applicant-subject
        apiName: applicantSubject
        type: string
        required: true
        minimumLength: 1
        maximumLength: 255
        classification: restricted
      - id: label
        type: string
        required: true
        minimumLength: 1
        maximumLength: 120
        classification: internal
      - id: applicant-id
        apiName: applicantId
        type: string
        required: true
        minimumLength: 1
        maximumLength: 255
        classification: internal

  business-claim-membership:
`)
  await replaceIn(registry, `              claim: registry_office
              operator: equals
      actions:
`, `              claim: registry_office
              operator: equals
        - recordType: application
          operations: [create]
          readableFields: [applicant-subject, applicant-id, label]
          writableFields: [applicant-subject, applicant-id, label]
          rowBoundaries: unrestricted
      actions:
`)
  await replaceIn(registry, `  business-claim-service:
`, `  business-applicant:
    actorKind: human
    requesterClients: [business-applicant]
    principalClaim: sub
    requiredScopes: ["registry:business:apply"]
    permissions:
      records:
        - recordType: application
          operations: [get, list]
          readableFields: [applicant-subject, applicant-id, label]
          rowBoundaries:
            - field: applicant-subject
              claim: sub
              operator: equals

  business-claim-service:
`)
  const dev = join(project, 'dev.yaml')
  await replaceIn(dev, `  business-claimant:
    subject: 00000000-0000-4000-8000-000000000202
    client: business-claimant
    roles: [claimant]
`, `  applicant:
    subject: 00000000-0000-4000-8000-000000000203
    client: business-applicant
    roles: [applicant]
`)
  await replaceIn(dev, `    business-claimant:
      breg:
        get:
          - "/v1/records/businesses/{recordId}"
`, `    applicant:
      breg:
        get:
          - /v1/records/applications
          - "/v1/records/applications/{recordId}"
`)
  const journeys = join(project, 'dev-journeys.yaml')
  await replaceIn(journeys, `            /data/domainData/registrationNumber: BR-STARTUP-2026-001
`, `            /data/domainData/registrationNumber: BR-STARTUP-2026-001
${applicantJourneySteps}`)
  await replaceIn(join(project, 'dev.yaml'), '      - "/v1/records/businesses/{recordId}"\n',
    '      - "/v1/records/businesses/{recordId}"\n        post: [/v1/actions/register-business]\n')
  await writeFile(join(project, 'web', 'src', 'page.ts'), 'document.title = "Local eSignet registration"\n')
  await writeFile(join(project, 'web', 'public', 'applicant.html'),
    '<!doctype html><html lang="en"><title>Applicant records</title><h1>Applicant records</h1></html>\n')
  await writeFile(join(project, 'session.yaml'), sessionFixture(await readFile(service)))
}

async function visitExternal(browser, report, kind, identity, onSession) {
  const page = await browser.newPage()
  try {
    const external = report.externalSignIns.find(candidate => candidate.kind === kind)
    assert.ok(external, `The run did not report the ${kind} sign-in.`)
    const { signIn, replaces } = external
    assert.equal(replaces, kind === 'external-applicant' ? applicantProvider : registrarProvider)
    await page.goto(signIn)
    await page.locator(`input[name="identity"][value="${identity}"]`).check()
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
    return await onSession(page)
  } finally {
    await page.close()
  }
}

async function person(page) {
  const me = await page.evaluate(async () => {
    const response = await fetch('/session/me')
    return { status: response.status, body: await response.json() }
  })
  assert.equal(me.status, 200, 'The Session who-am-I request must succeed.')
  assert.deepEqual(Object.keys(me.body.claims), ['sub'])
  assert.equal(typeof me.body.claims.sub, 'string')
  return me.body.claims.sub
}

export async function esignetPreview(browser, project, dev, productionCheck) {
  const file = join(project, 'session.yaml')
  const service = join(project, 'service.yaml')
  const journeys = join(project, 'dev-journeys.yaml')
  const fixture = sessionFixture(await readFile(service))
  assert.equal(await readFile(file, 'utf8'), fixture)
  let id
  let subject
  const first = await dev('start', project, '--ttl', '5m')
  try {
    assert.equal(first.status, 'ready')
    await productionCheck(first.runtimeConfigs.session)
    const written = await visitExternal(browser, first, 'external-registrar', 'registrar', async page => {
      await page.waitForURL(first.application)
      const subject = await person(page)
      const result = await page.evaluate(async () => {
        const answer = await fetch('/local-records/actions/register-business', {
          method: 'POST',
          headers: { 'Registry-Client': 'page', 'Content-Type': 'application/json', 'Idempotency-Key': 'esignet-register-business' },
          body: JSON.stringify({ input: { legalName: 'External Registrar Cooperative', registrationNumber: 'ESIGNET-COOP-001' } }),
        })
        return { status: answer.status, body: await answer.json() }
      })
      assert.equal(result.status, 200, 'BReg must allow the client-bound registrar Action.')
      const id = result.body.results.business.recordId
      assert.match(id, /^[a-f0-9-]{36}$/u)
      const registered = await page.evaluate(async () => {
        const answer = await fetch('/api/functions/register-business', {
          method: 'POST',
          headers: {
            'Registry-Client': 'page', 'Content-Type': 'application/json',
            'Idempotency-Key': '00000000-0000-4000-8000-000000000310',
          },
          body: JSON.stringify({ legalName: 'External Registrar Workshop', registrationNumber: 'ESIGNET-COOP-002' }),
        })
        return { status: answer.status, body: await answer.json() }
      })
      assert.equal(registered.status, 200, 'The external registrar must reach BReg through the Session function pass.')
      assert.match(registered.body.recordId, /^[a-f0-9-]{36}$/u)
      assert.notEqual(registered.body.recordId, id)
      return { subject, id }
    })
    await visitExternal(browser, first, 'external-applicant', 'applicant', async page => {
      await page.waitForURL(new URL('/applicant.html', first.application).href)
      const applicantSubject = await person(page)
      assert.notEqual(applicantSubject, authoredApplicantId,
        'The verified pairwise subject must differ from the authored applicant_id data.')
      const listed = await page.evaluate(async () => {
        const answer = await fetch('/applicant-records/records/applications', {
          headers: { 'Registry-Client': 'page' },
        })
        return { status: answer.status, body: await answer.json() }
      })
      assert.equal(listed.status, 200, 'The applicant must reach the exact client-bound BReg profile.')
      assert.deepEqual(listed.body.items.map(record => ({
        applicantSubject: record.domainData.applicantSubject,
        applicantId: record.domainData.applicantId,
        label: record.domainData.label,
      })), [{ applicantSubject, applicantId: authoredApplicantId, label: 'Pairwise-bound application' }],
      'BReg must use the verified pairwise subject, never authored applicant_id data, for row authority.')
    })
    subject = written.subject
    id = written.id
  } finally {
    await dev('stop', first.run_id)
  }
  const restarted = await dev('start', project, '--ttl', '5m')
  try {
    await visitExternal(browser, restarted, 'external-registrar', 'registrar', async page => {
      await page.waitForURL(restarted.application)
      assert.equal(await person(page), subject)
      const record = await page.evaluate(async id => {
        const answer = await fetch('/local-records/records/businesses/' + id, { headers: { 'Registry-Client': 'page' } })
        return { status: answer.status, body: await answer.json() }
      }, id)
      assert.equal(record.status, 200, 'BReg must allow the same actor to read the kept Record.')
      assert.equal(record.body.data.domainData.registrationNumber, 'ESIGNET-COOP-001')
    })
  } finally {
    await dev('stop', restarted.run_id, '--clean')
  }
  assert.equal(await readFile(file, 'utf8'), fixture)
  await writeFile(file, fixture.replace(signingKey, 'clientSecretRef: secret:file/external-sign-in-secret'))
  const secret = await dev('start', project, '--ttl', '5m')
  try {
    await visitExternal(browser, secret, 'external-registrar', 'registrar', async page => {
      await page.waitForURL('**/session/callback?*')
      const me = await page.request.get(new URL('/session/me', secret.application).href)
      assert.equal(me.status(), 401)
    })
    const status = await dev('status', secret.run_id)
    assert.ok(status.externalSignInFailures.some(failure => failure.phase === 'client authentication'))
  } finally {
    await dev('stop', secret.run_id, '--clean')
  }
  await writeFile(file, fixture.replace(exchangeClient, 'clientId: other-registration-client'))
  const refused = await dev('start', project, '--ttl', '5m')
  try {
    await visitExternal(browser, refused, 'external-registrar', 'registrar', async page => {
      await page.waitForURL(refused.application)
      await person(page)
      const status = await page.evaluate(async () => (await fetch('/local-records/records/businesses', {
        headers: { 'Registry-Client': 'page' },
      })).status)
      assert.ok([401, 403].includes(status))
    })
    const status = await dev('status', refused.run_id)
    assert.ok(status.externalSignInFailures.some(failure => failure.phase === 'product call'))
  } finally {
    await dev('stop', refused.run_id, '--clean')
  }
  await writeFile(file, fixture.replace(applicantExchangeClient, 'clientId: other-applicant-client'))
  const applicantRefused = await dev('start', project, '--ttl', '5m')
  try {
    await visitExternal(browser, applicantRefused, 'external-applicant', 'applicant', async page => {
      await page.waitForURL(new URL('/applicant.html', applicantRefused.application).href)
      await person(page)
      const status = await page.evaluate(async () => (await fetch('/applicant-records/records/applications', {
        headers: { 'Registry-Client': 'page' },
      })).status)
      assert.ok([401, 403].includes(status), 'BReg must refuse a token from a different requester client.')
    })
    const status = await dev('status', applicantRefused.run_id)
    assert.ok(status.externalSignInFailures.some(failure => failure.phase === 'product call'))
  } finally {
    await dev('stop', applicantRefused.run_id, '--clean')
  }
  const declared = await readFile(service, 'utf8')
  const declaredJourneys = await readFile(journeys, 'utf8')
  const nativeJourneys = declaredJourneys.replace(applicantJourneySteps, '')
  assert.notEqual(nativeJourneys, declaredJourneys, 'The native fallback must remove the external subject journey steps.')
  await writeFile(service, declared.replace('session: session.yaml\n', ''))
  await writeFile(journeys, nativeJourneys)
  const native = await dev('start', project, '--ttl', '5m')
  try {
    assert.equal(native.externalSignIns, undefined)
    assert.deepEqual(native.signInAs, ['applicant', 'registrar'])
  } finally {
    await dev('stop', native.run_id, '--clean')
    await writeFile(service, declared)
    await writeFile(journeys, declaredJourneys)
    await writeFile(file, fixture)
  }
  return {
    checkedProductRead: true, checkedPageFunction: true, subjectRetained: true, clientAuthenticationRefused: true,
    productRefused: true, pairwiseRowBoundary: true, authoredApplicantIdRefused: true,
    applicantRequesterClientRefused: true, nativePreviewUnchanged: true,
  }
}

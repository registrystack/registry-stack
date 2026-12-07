// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { cp, mkdir, readFile, writeFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const products = fileURLToPath(new URL('../../', import.meta.url))
const applicantProvider = 'https://applicant-id.example.invalid'
const reviewerProvider = 'https://reviewer-id.example.invalid'

// Compose the canonical product fixtures in scratch. The facility keeps its
// registration seed and the Casework project keeps its current-source policy.
export async function stageCurrentSourcePreview(project, { eSignet = false, pageAsService = false } = {}) {
  await cp(join(products, 'breg/examples/facility'), join(project, 'facility'), { recursive: true })
  await cp(join(products, 'casework/examples/canonical-review'), join(project, 'review'), { recursive: true })
  const policy = join(project, 'review/casework.yaml')
  let casework = (await readFile(policy, 'utf8'))
    .replace('deploymentRef: facility-registry', 'deploymentRef: facility-proposal-context')
  if (eSignet) {
    casework = casework.replace('requiredScopes: [casework:staff]', 'requiredScopes: [registry:proposal:review]')
  }
  await writeFile(policy, casework)
  const facilityPlan = await readFile(join(project, 'facility/dev.yaml'), 'utf8')
  const facilityService = await readFile(join(project, 'facility/service.yaml'), 'utf8')
  if (pageAsService) {
    const registryFile = join(project, 'facility/registry.yaml')
    const registry = await readFile(registryFile, 'utf8')
    const compatible = registry.replace(
      'requesterClients: [casework-service]',
      'requesterClients: [casework-service, review-facility-functions-context-status]',
    )
    assert.notEqual(compatible, registry, 'The page service client insertion no longer matches.')
    await writeFile(registryFile, compatible)
  }
  const roles = facilityService.slice(facilityService.indexOf('\nroles:'))
  await writeFile(join(project, 'manifest.yaml'), 'public_services:\n  - id: review-facility\n    title: Review a facility proposal\n')
  const service = `apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
service:
  manifest: manifest.yaml
  publicService: review-facility
products:
  breg:
    projects:
      breg:
        path: facility
  casework:
    path: review
ui:
  project: web
  output: dist
${eSignet ? 'session: session.yaml\n' : ''}functions:
  review-context:
    asCaller: [casework]
${pageAsService ? `    asService:
      role: context-status
      products: [breg]
` : ''}    callers:
      page:
        roles: [staff]
` + roles + `  staff:
    actorKind: human
    accessProfiles:
      casework: [staff]
  administrator:
    actorKind: human
    accessProfiles:
      casework: [administrator]
  requester:
    actorKind: service
    accessProfiles:
      casework: [requester]
  context-status:
    actorKind: service
    accessProfiles:
      breg: [casework-review-status]
`
  await writeFile(join(project, 'service.yaml'), service)
  if (eSignet) {
    await writeFile(join(project, 'session.yaml'), `apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1
kind: PlatformSessionRuntimeConfig
personAudience: urn:example:facility-registry
modules:
  - id: breg
    product: breg
    prefix: /registry/breg/
    audience: urn:example:facility-registry
    signIns: [esignet-applicant]
    upstream:
      cluster: breg
      prefixRewrite: /
  - id: casework
    product: casework
    prefix: /registry/casework/
    audience: urn:example:facility-review
    signIns: [esignet-reviewer]
    upstream:
      cluster: casework
      prefixRewrite: /
    sourceReads:
      sourceAudience: urn:example:facility-registry
      sourceProfiles:
        esignet-reviewer: proposal-reviewer
      upstream: breg
pages:
  - prefix: /
    signIn: esignet-applicant
    upstream:
      cluster: preview
      prefixRewrite: /
  - prefix: /review.html
    signIn: esignet-reviewer
    upstream:
      cluster: preview
functions:
  serviceId: review-facility
  declarationDigest: "sha256:${createHash('sha256').update(service).digest('hex')}"
  entries:
    review-context:
      prefix: /api/functions/review-context
      callers:
        page:
          signIns: [esignet-reviewer]
      asCaller:
        - product: casework
          module: casework
${pageAsService ? `      asService:
        role: context-status
        products:
          - product: breg
            module: breg
  serviceIdentities:
    - role: context-status
      clientId: review-facility-functions-context-status
      signingKeyRef: secret:file/authored-function-key
      requiredScopes:
        breg: [registry:proposal:review-status]
` : ''}signIns:
  esignet-applicant:
    clientId: facility-applicant-pages
    clientSigningKeyRef: secret:file/esignet-applicant-key
    scopes: []
    identityProvider:
      id: ${applicantProvider}
      authorization: ${applicantProvider}/authorize
      token: ${applicantProvider}/token
      jwks: ${applicantProvider}/jwks
    productTokens:
      clientId: author
      signingKeyRef: secret:file/applicant-exchange-key
      scopes: [registry:facility:correction:submit]
  esignet-reviewer:
    clientId: facility-review-pages
    clientSigningKeyRef: secret:file/esignet-sign-in-key
    scopes: []
    identityProvider:
      id: ${reviewerProvider}
      authorization: ${reviewerProvider}/authorize
      token: ${reviewerProvider}/token
      jwks: ${reviewerProvider}/jwks
    productTokens:
      clientId: reviewer
      signingKeyRef: secret:file/product-exchange-key
      scopes: [registry:proposal:review]
me:
  claims: [sub]
`)
  }
  await writeFile(join(project, 'dev.yaml'), facilityPlan
    .replace('issuer: https://identity.facility.example.test\nproducts:\n  breg:\n    projects:\n      breg:\n        path: .', 'issuer: run')
    .replace('  breg: "urn:example:facility-registry"\n', '  breg: "urn:example:facility-registry"\n  casework: "urn:example:facility-review"\n')
    .replace('roles: [proposal-reviewer]', 'roles: [proposal-reviewer, staff]')
    .replace('journeyFile: dev-journeys.yaml\n', '') + `  function-reviewer:
    subject: synthetic-function-reviewer
    client: function-reviewer
    roles: [proposal-reviewer, staff]
    claims:
      breg:
        jurisdiction: zone-a
    purposes:
      breg: facility-review
  administrator:
    subject: synthetic-administrator
    client: administrator
    roles: [administrator]
  requester:
    subject: facility-registry-review-producer
    client: requester
    roles: [requester]
  context-status:
    subject: context-status
    client: casework-service
    roles: [context-status]
    purposes:
      breg: facility-review
journeyFile: dev-journeys.yaml
bindings:
  bregReviewAuthority:
    id: casework
    producer: facility-registry
    identity: requester
    runIssuerBinding:
      producer:
        expectedIssuer: https://identity.example.test
        expectedProfile: requester
        expectedSubject: facility-registry-review-producer
      initiator:
        expectedIssuer: https://identity.example.test
        trust: run-test-people
  caseworkContextProvider:
    id: facility-proposal-context
    identity: context-status
    action: correct-address
preview:
  page: ${eSignet ? '/review.html' : '/'}
  actors:
${eSignet ? `    author:
      breg:
        get: ["/v1/proposals/{recordId}"]
        post: [/v1/actions/correct-address/proposals]
    reviewer:
      casework:
        get: [/v1/review-tasks, "/v1/review-tasks/{taskId}/context"]
` : `    author:
      breg:
        get: ["/v1/proposals/{recordId}"]
        post: [/v1/actions/correct-address/proposals]
    reviewer:
      casework:
        get: [/v1/review-tasks, "/v1/review-tasks/{taskId}/context"]
        post: ["/v1/review-tasks/{taskId}/claim", "/v1/review-tasks/{taskId}/decisions"]
    function-reviewer: {}
`}
`)
  const functionRoot = join(project, 'functions/review-context')
  await mkdir(functionRoot)
  await writeFile(join(functionRoot, 'index.ts'), `import { defineFunction } from '../../generated/server.js'

export default defineFunction('review-context', async (request, ctx) => {
  const { taskId${pageAsService ? ', proposalId' : ''} } = await request.json() as { taskId: string${pageAsService ? ', proposalId: string' : ''} }
  const answer = await ctx.asCaller.casework.call('getReviewTaskContext', {
    path: { taskId },
    query: { accessProfile: 'staff' },
  })
${pageAsService ? `  const status = await ctx.asService.breg.call('proposals.get-review-status', {
    path: { proposal_id: proposalId },
    query: { accessProfile: 'casework-review-status' },
  })
  return Response.json({ ...answer.data, serviceProposalId: status.data.id })` : '  return Response.json(answer.data)'}
})
`)
  const seed = await readFile(join(project, 'facility/dev-journeys.yaml'), 'utf8')
  await writeFile(join(project, 'dev-journeys.yaml'), seed + `      - id: start-correction
        product: breg
        as: author
        method: POST
        path: /v1/actions/correct-address/proposals
        headers:
          Idempotency-Key: start-correction
        body:
          input:
            facilityId: "{{facility}}"
            addressLine: 39 Example Road
            city: Example city
            postalCode: "10200"
        expect:
          status: 201
        capture:
          proposal:
            type: pointer
            pointer: /id
          draftEtag:
            type: header
            header: etag
      - id: submit-correction
        product: breg
        as: author
        method: POST
        path: "/v1/proposals/{{proposal}}/submit"
        headers:
          If-Match: "{{draftEtag}}"
          Idempotency-Key: submit-correction
        body: {}
        expect:
          status: 200
  - id: staff-the-queue
    steps:
      - id: bootstrap
        product: casework
        as: administrator
        method: POST
        path: /v1/directory/bootstrap
        headers:
          If-Match: '"0"'
          Idempotency-Key: staff-facility-reviewers
        body:
          teamId: facility-reviewers
          staff:
            - issuer: "{{run.issuer}}"
              subject: ${eSignet ? "'{{run.signInSubject.esignet-reviewer.reviewer}}'" : 'synthetic-reviewer'}
${eSignet ? '' : `            - issuer: "{{run.issuer}}"
              subject: synthetic-function-reviewer
`}          supervisors: []
          queueId: facility-addresses
        expect:
          status: 200
  - id: read-current-source
    steps:
      - id: wait-for-task
        product: casework
        as: reviewer
        method: GET
        path: /v1/review-tasks?queue=facility-addresses
        expect:
          status: 200
        poll:
          maximumWaitMilliseconds: 30000
          pollIntervalMilliseconds: 250
        capture:
          task:
            type: pointer
            pointer: /items/0/taskId
      - id: read-context
        product: casework
        as: reviewer
        method: GET
        path: "/v1/review-tasks/{{task}}/context"
        expect:
          status: 200
          json:
            /context/projection/display/currentAddressLine: 1 Example Road
`)
  const page = '<!doctype html><html lang="en"><title>Facility proposal review</title><script type="module" src="/app.js"></script></html>\n'
  await writeFile(join(project, 'web/public/index.html'), page)
  if (eSignet) {
    await writeFile(join(project, 'web/public/review.html'), page)
  }
  await writeFile(join(project, 'web/src/page.ts'), 'document.documentElement.dataset.previewLoaded = "true"\n')
}

async function exerciseCurrentSourceReview(browser, report, { external = false, pageAsService = false } = {}) {
  const nativeReview = report.scenarios.find(journey => journey.id === 'read-current-source')
  assert.deepEqual(nativeReview?.steps.map(({ id, status, result }) => ({ id, status, result })), [
    { id: 'wait-for-task', status: 200, result: 'passed' },
    { id: 'read-context', status: 200, result: 'passed' },
  ])
  assert.ok(report.scenarios.every(journey => journey.result === 'passed'), 'The facility seed and review staffing must pass.')
  const application = new URL(report.application)
  const signInUrls = new Map()
  if (external) {
    assert.deepEqual(report.externalSignIns?.map(({ kind, replaces }) => ({ kind, replaces })), [
      { kind: 'esignet-applicant', replaces: applicantProvider },
      { kind: 'esignet-reviewer', replaces: reviewerProvider },
    ])
    for (const { kind, signIn } of report.externalSignIns) {
      const address = new URL(signIn)
      assert.equal(address.origin, application.origin)
      assert.equal(address.pathname, '/session/sign-in')
      signInUrls.set(kind, address)
    }
    assert.equal(signInUrls.get('esignet-applicant').searchParams.get('return'), '/',
      'The reported applicant sign-in must return to the applicant page.')
    assert.equal(signInUrls.get('esignet-reviewer').searchParams.get('return'), '/review.html',
      'The reported reviewer sign-in must return to the reviewer page.')
  } else {
    assert.deepEqual(report.signInAs, ['author', 'function-reviewer', 'reviewer'])
  }
  assert.equal(report.previewActors, undefined)
  const audit = (await readFile(join(dirname(report.logs), 'session-audit.jsonl'), 'utf8'))
    .trim().split('\n').filter(Boolean).map(line => JSON.parse(line))
    .filter(entry => entry.phase === 'response' && entry.record?.outcome === 'ok')
  const signedIn = audit.filter(entry => entry.record.action === 'sign-in')
  const signedOut = audit.filter(entry => entry.record.action === 'sign-out')
  const sourceReads = audit.filter(entry => entry.record.action === 'source-swap')
  assert.equal(signedIn.length, 1, 'The current-source startup journey must establish only its declared reviewer session.')
  assert.equal(signedOut.length, 1, 'The current-source startup journey must sign out its reviewer session.')
  assert.ok(sourceReads.length > 0, 'The current-source startup journey must exercise the checked source relay.')
  assert.equal(signedOut[0].record.principalPseudonym, signedIn[0].record.principalPseudonym)
  assert.ok(sourceReads.every(entry => entry.record.principalPseudonym === signedIn[0].record.principalPseudonym))
  assert.ok(audit.indexOf(signedOut[0]) > audit.indexOf(sourceReads.at(-1)))
  const runtime = await readFile(join(dirname(report.logs), 'casework-runtime.yaml'), 'utf8')
  const readUrl = runtime.match(/readUrl: ['"]?(http:\/\/127\.0\.0\.1:\d+\/source\/)/u)?.[1]
  assert.ok(readUrl, 'Casework must use the run-private source listener.')
  assert.match(runtime, /humanSourceReads:\n(?: {6,}[^\n]*\n)* {6,}mode: session/u)
  assert.notEqual(new URL(readUrl).origin, application.origin)
  const publicSource = await fetch(new URL('/source/v1/registry?accessProfile=proposal-reviewer', application), {
    headers: { origin: application.origin, 'registry-client': 'page' },
  })
  assert.equal(publicSource.status, 404)
  await publicSource.body?.cancel()
  const privateSource = await fetch(readUrl + 'v1/registry?accessProfile=proposal-reviewer', {
    headers: { authorization: 'Bearer unindexed' },
  })
  assert.equal(privateSource.status, 401)
  assert.equal((await privateSource.json()).code, 'session.expired')
  const reviewer = await browser.newPage()
  const functionReviewer = external ? undefined : await browser.newPage()
  const author = await browser.newPage()
  try {
    const signIn = async (page, actor, landing = application, start = landing) => {
      await page.goto(start.href)
      await page.locator(`input[name="identity"][value="${actor}"]`).check()
      await Promise.all([
        page.waitForURL(landing.href),
        page.getByRole('button', { name: 'Sign in', exact: true }).click(),
      ])
    }
    await signIn(reviewer, 'reviewer', external ? new URL('/review.html', application) : application,
      signInUrls.get('esignet-reviewer'))
    if (external) {
      await reviewer.locator('html[data-preview-loaded="true"]').waitFor({ state: 'attached' })
      const identity = await reviewer.evaluate(async () => {
        const answer = await fetch('/session/me')
        return { status: answer.status, body: await answer.json() }
      })
      assert.equal(identity.status, 200)
      assert.equal(identity.body.signIn, 'esignet-reviewer')
      assert.deepEqual(Object.keys(identity.body.claims), ['sub'])
      assert.match(identity.body.claims.sub, /^[A-Za-z0-9_-]{43}$/u)
    }
    const read = (page, path, method = 'GET', options = {}) => page.evaluate(async ({ path, method, options }) => {
      const headers = new Headers({ 'registry-client': 'page', accept: 'application/json' })
      if (options.body !== undefined) headers.set('content-type', 'application/json')
      if (options.revision !== undefined) {
        headers.set('if-match', '"' + options.revision + '"')
        headers.set('idempotency-key', crypto.randomUUID())
      }
      const answer = await fetch(path, { method, headers, body: JSON.stringify(options.body) })
      return { status: answer.status, body: await answer.json().catch(() => null) }
    }, { path, method, options })
    const poll = async (page, path, select) => {
      const deadline = performance.now() + 30_000
      do {
        const answer = await read(page, path)
        assert.equal(answer.status, 200, path)
        const result = select(answer.body)
        if (result) return result
        await new Promise(resolve => setTimeout(resolve, 250))
      } while (performance.now() < deadline)
      assert.fail('Timed out waiting for ' + path)
    }
    const tasks = '/registry/casework/v1/review-tasks'
    const task = await poll(reviewer, tasks + '?queue=facility-addresses', value => value.items[0])
    const taskPath = tasks + '/' + task.taskId
    if (external) {
      const context = await read(reviewer, taskPath + '/context')
      assert.equal(context.status, 200)
      assert.equal(context.body.context.projection.display.currentAddressLine, '1 Example Road')
      const directRegistry = await read(reviewer, '/registry/breg/v1/proposals/' + task.subject.id)
      assert.equal(directRegistry.status, 403, 'The reviewer can reach BReg through Casework only.')
      assert.equal(directRegistry.body.code, 'session.refused')
      const functionContext = await read(
        reviewer, '/api/functions/review-context', 'POST', {
          body: pageAsService ? { taskId: task.taskId, proposalId: task.subject.id } : { taskId: task.taskId },
        })
      assert.equal(functionContext.status, 200)
      assert.equal(functionContext.body.context.projection.display.currentAddressLine, '1 Example Road')
      if (pageAsService) assert.equal(functionContext.body.serviceProposalId, task.subject.id)

      // The author has only a BReg grant. This second sign-in succeeds on
      // the shared origin and cannot open the Casework module.
      await signIn(author, 'author', new URL('/', application), signInUrls.get('esignet-applicant'))
      const applicant = await read(author, '/session/me')
      assert.equal(applicant.status, 200)
      assert.equal(applicant.body.signIn, 'esignet-applicant')
      assert.deepEqual(Object.keys(applicant.body.claims), ['sub'])
      assert.match(applicant.body.claims.sub, /^[A-Za-z0-9_-]{43}$/u)
      const casework = await read(author, tasks)
      assert.equal(casework.status, 403)
      assert.equal(casework.body.code, 'session.refused')
      return {
        context: 'current-source', functionContext: 'current-source', applicant: 'breg-only',
        reviewerDirectBreg: 'refused',
        ...(pageAsService ? { pageAsService: 'session' } : {}),
        privateListener: new URL(readUrl).origin,
      }
    }
    await signIn(functionReviewer, 'function-reviewer')
    await signIn(author, 'author')
    assert.equal((await read(functionReviewer, taskPath + '/context')).status, 404)
    const functionContext = await read(
      functionReviewer, '/api/functions/review-context', 'POST', {
        body: pageAsService ? { taskId: task.taskId, proposalId: task.subject.id } : { taskId: task.taskId },
      })
    assert.equal(functionContext.status, 200)
    assert.equal(functionContext.body.context.projection.display.currentAddressLine, '1 Example Road')
    if (pageAsService) assert.equal(functionContext.body.serviceProposalId, task.subject.id)
    const context = await read(reviewer, taskPath + '/context')
    assert.equal(context.status, 200)
    assert.equal(context.body.context.projection.display.currentAddressLine, '1 Example Road')
    const claimed = await read(reviewer, taskPath + '/claim', 'POST', { revision: task.revision })
    assert.equal(claimed.status, 200)
    const decided = await read(reviewer, taskPath + '/decisions', 'POST', {
      revision: claimed.body.revision,
      body: { decision: { type: 'approve', outcome: 'approved' } },
    })
    assert.equal(decided.status, 204)
    await poll(author, '/registry/breg/v1/proposals/' + task.subject.id,
      value => value.decision?.status === 'approved')
    return {
      context: 'current-source', functionContext: 'current-source', decision: 'approved',
      ...(pageAsService ? { pageAsService: 'session' } : {}),
      privateListener: new URL(readUrl).origin,
    }
  } finally {
    await Promise.all([reviewer, functionReviewer, author].filter(Boolean).map(page => page.close()))
  }
}

export async function currentSourceReview(browser, _url, _journey, report) {
  return exerciseCurrentSourceReview(browser, report)
}

export async function currentSourceEsignetReview(browser, _url, _journey, report) {
  return exerciseCurrentSourceReview(browser, report, { external: true, pageAsService: true })
}

export async function currentSourcePageAsService(browser, _url, _journey, report) {
  return exerciseCurrentSourceReview(browser, report, { pageAsService: true })
}

// Keep both authored profiles on both reviewers while changing only their
// authority on the paired Action. The ineligible profile sorts first.
export async function checkCurrentSourceProfiles(project, check) {
  const service = join(project, 'service.yaml')
  const roles = await readFile(service, 'utf8')
  await writeFile(service, roles.replace('breg: [proposal-reviewer]', 'breg: [alternate-reviewer, proposal-reviewer]'))
  const registry = join(project, 'facility/registry.yaml')
  const source = await readFile(registry, 'utf8')
  const reviewer = source.match(/^  proposal-reviewer:\n[\s\S]*?(?=^  casework-review-status:)/mu)?.[0]
  assert.ok(reviewer)
  const recordsOnly = reviewer.slice(0, reviewer.indexOf('      proposals:'))
  const alternate = 'alternate-reviewer'
  const withProfiles = (first, second) =>
    source.replace(reviewer, first.replace('proposal-reviewer:', alternate + ':') + second)

  for (const [first, second, refusal] of [
    [recordsOnly, recordsOnly, /none grants get-review-context/u],
    [reviewer, reviewer, /multiple profiles grant get-review-context/u],
  ]) {
    await writeFile(registry, withProfiles(first, second))
    await assert.rejects(check(), error => {
      assert.equal(error.code, 1)
      const report = JSON.parse(error.stdout)
      const diagnostics = report.diagnostics ?? report.error?.diagnostics
      const message = Array.isArray(diagnostics)
        ? diagnostics.map(diagnostic => diagnostic.message).join('\n')
        : report.error?.message
      assert.equal(typeof message, 'string', 'The failed check has no diagnostic message.')
      assert.match(message, refusal)
      for (const name of ['function-reviewer', 'correct-address', alternate, 'proposal-reviewer']) {
        assert.ok(message.includes(name), message)
      }
      return true
    })
  }
  await writeFile(registry, withProfiles(recordsOnly, reviewer))
  const result = await check()
  assert.deepEqual(result.previewReviewSources, ['function-reviewer', 'reviewer'].map(actor => ({
    actor, action: 'correct-address', profile: 'proposal-reviewer',
  })))
}

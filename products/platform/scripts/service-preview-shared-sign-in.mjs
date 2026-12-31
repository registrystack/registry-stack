// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { cp, mkdir, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { previewClientArchive, stagePreviewClient } from './prepare-service-preview-locks.mjs'
import { stageEsignetPreview } from './service-preview-esignet.mjs'
import { readCompleteAuditEntries } from './service-preview-session-probes.mjs'

const businesses = '/local-records/records/businesses'
const applications = '/applicant-records/records/applications'

// Use only A's authenticated registrar route. The selector is data, never
// caller authority. The other host's login never supplies a header or cookie.
async function lookup(registrar, company, { issuer, subject }, appointment) {
  const response = await registrar.post(
    '/local-records/records/appointments:lookup?accessProfile=business-registrar&$select=company',
    { selector: 'by-company-person', values: { company, issuer, subject } },
    appointment ? 200 : 404,
  )
  if (appointment) {
    assert.ok(response.data?.recordId === appointment && response.data.domainData.company === company)
    assert.deepEqual(Object.keys(response.data.domainData), ['company'])
  } else {
    assert.ok(
      response.code === 'lookup.unresolved' && !('data' in response),
      'Expected an unresolved lookup with no record.',
    )
  }
}

async function appoint(first, registrar, signIn) {
  const registration = await registrar.post(
    '/local-records/actions/register-business',
    { input: { legalName: 'Synthetic Appointment Cooperative', registrationNumber: 'HOST-APPOINT-001' } },
    200,
    'register-company',
  )
  const company = registration.results.business.recordId
  assert.ok(/^[a-f0-9-]{36}$/u.test(company))
  const { issuer, subject } = registrar
  await lookup(registrar, company, registrar, null)
  const result = await registrar.post(
    '/local-records/actions/appoint-person',
    { input: { company, issuer, subject, office: 'central' } },
    200,
    'appoint-person',
  )
  const appointment = result.results.appointment.recordId
  assert.ok(/^[a-f0-9-]{36}$/u.test(appointment))
  await lookup(registrar, company, registrar, appointment)
  const colleague = await signIn(first, 'external-registrar', 'colleague')
  assert.ok(colleague.issuer === issuer && colleague.client === registrar.client && colleague.subject !== subject)
  await lookup(colleague, company, colleague, null)
  await colleague.signOut()
  return { company, appointment, issuer, subject, client: registrar.client }
}

async function restarts(project, run, saved, signIn) {
  const { company, appointment, subject, issuer, client } = saved
  await run(
    project,
    async report => {
      const resumed = await signIn(report, 'external-registrar', 'registrar')
      assert.ok(resumed.client === client && resumed.subject === subject, 'Expected retained client and subject.')
      await lookup(resumed, company, saved, appointment)
      assert.ok(resumed.issuer !== issuer, 'Expected a distinct run-local issuer for this control.')
      await lookup(resumed, company, resumed, null)
      await resumed.signOut()
    },
    { resumed: true },
  )
  await run(project, async report => {
    const fresh = await signIn(report, 'external-registrar', 'registrar')
    assert.ok(fresh.client === client && fresh.subject !== subject, 'Expected a fresh pairwise subject.')
    await lookup(fresh, company, saved, null)
    assert.ok((await fresh.get(`${businesses}/${company}`, 404)).code === 'resource.not-found')
    await fresh.signOut()
  })
}

// Only A owns this synthetic registry. A registrar can invoke the appointment
// action and resolve an exact company/person tuple within the same office.
// No identity fields are returned by the lookup or granted to B.
async function stageAppointments(project) {
  const registry = join(project, 'project', 'registry.yaml')
  const fields = `      - id: company
        type: reference
        target: business
        required: true
        classification: internal
      - id: issuer
        type: string
        required: true
        minimumLength: 1
        maximumLength: 96
        classification: restricted
      - id: subject
        type: string
        required: true
        minimumLength: 1
        maximumLength: 128
        classification: restricted
      - id: office
        type: string
        required: true
        minimumLength: 1
        maximumLength: 40
        classification: internal`
  await replaceIn(
    registry,
    '\nrecordTypes:\n',
    `
recordTypes:
  appointment:
    route: appointments
    primaryDataset: businesses
    mutationMode: mutable
    label: Company appointment
    description: One appointed person for a company in the registrar's office.
    fields:
${fields}
    constraints:
      - type: unique
        fields: [company, issuer, subject]
    lookups:
      - id: by-company-person
        fields: [company, issuer, subject]
`,
  )
  await replaceIn(
    registry,
    '\nactions:\n',
    `
actions:
  appoint-person:
    label: Appoint person
    description: Appoint a person to a registered company in the registrar's office.
    execution:
      mode: immediate
    inputs:
${fields}
    plan:
      type: fixed
      effects:
        - id: appointment
          target:
            recordType: appointment
          operation: create
          set:
            company: {fromInput: company}
            issuer: {fromInput: issuer}
            subject: {fromInput: subject}
            office: {fromInput: office}
`,
  )
  await replaceIn(
    registry,
    '      actions:\n        - action: register-business',
    `        - recordType: appointment
          operations: [lookup]
          readableFields: [company]
          rowBoundaries:
            - {field: office, claim: registry_office, operator: equals}
          lookups:
            - selector: by-company-person
              valueOrigin: request
      actions:
        - action: appoint-person
          operations: [invoke]
          results: [appointment]
          targets:
            - recordType: appointment
              rowBoundaries:
                - {field: office, claim: registry_office, operator: equals}
            - recordType: business
              rowBoundaries:
                - {field: registering-office, claim: registry_office, operator: equals}
        - action: register-business`,
  )
  const plan = join(project, 'dev.yaml')
  await replaceIn(
    plan,
    'people:\n',
    `people:
  colleague:
    subject: synthetic-colleague
    client: business-registrar
    roles: [registrar]
    claims:
      breg:
        registry_office: central
`,
  )
  await replaceIn(
    plan,
    '  actors:\n',
    `  actors:
    colleague:
      breg:
        post: ["/v1/records/appointments:lookup"]
`,
  )
  await replaceIn(
    plan,
    'post: [/v1/actions/register-business]',
    'post: [/v1/actions/register-business, /v1/actions/appoint-person, "/v1/records/appointments:lookup"]',
  )
}

async function independentSignIns(hosts, run, signIn, stopHostFirst) {
  let saved
  const host = 'host:external-registrar'

  await run(
    hosts.register,
    async first => {
      const registrar = await signIn(first, 'external-registrar', 'registrar')
      assert.ok((await registrar.get(businesses, 200)).items.length > 0)
      assert.equal((await registrar.get(applications, 403)).code, 'session.refused')

      saved = await appoint(first, registrar, signIn)
      // Each control changes one authored input. Never send a caller's
      // credentials to the other project, even in a refusal case.
      const joinProvider = `${first.run_id}:external-applicant`
      let clientIssuer
      for (const control of ['otherProvider', 'otherClient']) {
        await run(
          hosts[control],
          async report => {
            const applicant = await signIn(report, 'external-applicant', 'applicant')
            await applicant.get(applications, 200)
            await lookup(registrar, saved.company, applicant, null)
            await applicant.signOut()
            if (control === 'otherProvider') {
              assert.notEqual(applicant.provider, registrar.provider)
              assert.equal(applicant.client, registrar.client)
              assert.ok(applicant.issuer !== registrar.issuer, 'An unrelated provider must remain distinct.')
            } else {
              assert.equal(applicant.provider, registrar.provider)
              assert.notEqual(applicant.client, registrar.client)
              assert.ok(applicant.subject !== registrar.subject, 'Different clients need pairwise subjects.')
              clientIssuer = applicant.issuer
            }
          },
          { sharing: control === 'otherClient' ? joinProvider : undefined },
        )
      }

      // Identical authored inputs without a join must still be isolated.
      await run(hosts.permits, async isolated => {
        const local = await signIn(isolated, 'external-applicant', 'applicant')
        assert.ok(
          local.client === registrar.client && local.issuer !== registrar.issuer && local.subject !== registrar.subject,
        )
        await local.signOut()
      })
      await run(
        hosts.permits,
        async second => {
          assert.notEqual(first.run_id, second.run_id)
          assert.notEqual(first.issuer, second.issuer, 'Product issuers must remain independent.')
          assert.notEqual(new URL(first.application).origin, new URL(second.application).origin)
          const applicant = await signIn(second, 'external-applicant', 'applicant')
          const other = await signIn(second, 'external-applicant', 'other')
          assert.equal(other.client, applicant.client)
          assert.ok(
            other.issuer === applicant.issuer && other.subject !== applicant.subject,
            'Another person at the same provider must remain distinct.',
          )
          assert.equal((await other.get(applications, 200)).items.length, 0)
          await lookup(registrar, saved.company, other, null)
          await other.signOut()
          assert.notEqual(applicant.redirect, registrar.redirect)
          // A lookup for the independently observed B person requires both
          // exact callbacks to have succeeded under the same issuer and client.
          assert.equal(applicant.provider, registrar.provider)
          assert.equal(applicant.client, registrar.client)
          const sameIssuer = applicant.issuer === registrar.issuer
          const sameSubject = applicant.subject === registrar.subject
          assert.deepEqual(
            { sameIssuer, sameSubject, sameIssuerForOtherClient: clientIssuer === registrar.issuer },
            { sameIssuer: true, sameSubject: true, sameIssuerForOtherClient: true },
            'The same provider, client and person must match across hosts.',
          )
          await lookup(registrar, saved.company, applicant, saved.appointment)

          assert.equal((await applicant.get(businesses, 403)).code, 'session.refused')
          await registrar.get(businesses, 200)
          await registrar.signOut()
          const visible = await applicant.get(applications, 200)
          assert.equal(visible.items.length, 1)
          assert.ok(
            visible.items[0].domainData.applicantSubject === applicant.subject,
            'The surviving session must read only its own application.',
          )
          await applicant.signOut()
        },
        { sharing: joinProvider, retain: true },
      )
    },
    { retain: true, sharing: host },
  )
  // A's startup journey seeds an application for the unshared applicant
  // kind. A new applicant client must not inherit that completed journey.
  const session = join(hosts.register, 'session.yaml')
  const original = await readFile(session, 'utf8')
  try {
    await replaceIn(session, 'clientId: applicant-pages', 'clientId: changed-applicant-pages')
    await run(hosts.register, undefined, { sharing: host, expectRefusal: true })
  } finally {
    await writeFile(session, original)
  }
  await run(
    hosts.register,
    async resumed => {
      const local = await signIn(resumed, 'external-applicant', 'applicant')
      const seeded = await local.get(applications, 200)
      assert.ok(
        seeded.items.length === 1 && seeded.items[0].domainData.applicantSubject === local.subject,
        'Restoring the original applicant client must restore access to the seeded application.',
      )
      await local.signOut()
      const registrar = await signIn(resumed, 'external-registrar', 'registrar')
      assert.ok(
        registrar.issuer === saved.issuer && registrar.subject === saved.subject,
        'Retained shared issuer and subject must match.',
      )
      await lookup(registrar, saved.company, registrar, saved.appointment)
      await run(
        hosts.permits,
        async joined => {
          const applicant = await signIn(joined, 'external-applicant', 'applicant')
          assert.ok(
            applicant.client === registrar.client &&
              applicant.issuer === registrar.issuer &&
              applicant.subject === registrar.subject,
          )
          await lookup(registrar, saved.company, applicant, saved.appointment)
          const records = await applicant.get(applications, 200)
          assert.ok(records.items.length === 1 && records.items[0].domainData.applicantSubject === applicant.subject)
          await applicant.signOut()
          await registrar.get(businesses, 200)
          await registrar.signOut()
          await stopHostFirst(resumed.run_id, joined.run_id)
        },
        { resumed: true, sharing: `${resumed.run_id}:external-applicant` },
      )
    },
    { resumed: true, sharing: host },
  )
  await run(
    hosts.register,
    async fresh => {
      const person = await signIn(fresh, 'external-registrar', 'registrar')
      assert.ok(person.subject !== saved.subject)
      await lookup(person, saved.company, saved, null)
      await person.signOut()
    },
    { sharing: host },
  )

  // The unshared provider keeps the pairwise key but binds a fresh
  // listener on restart. Exercise the same-subject, other-issuer refusal.
  let isolated
  await run(
    hosts.register,
    async first => {
      const registrar = await signIn(first, 'external-registrar', 'registrar')
      isolated = await appoint(first, registrar, signIn)
      await registrar.signOut()
    },
    { retain: true },
  )
  await restarts(hosts.register, run, isolated, signIn)
}

function loopback(value, path) {
  const url = URL.parse(value)
  assert.ok(
    url &&
      url.protocol === 'http:' &&
      url.hostname === '127.0.0.1' &&
      url.port &&
      !url.username &&
      !url.password &&
      !url.hash &&
      url.pathname === path,
    'Expected the designated local sign-in endpoint.',
  )
  return url
}

function cookie(response, name) {
  const pairs = response.headers.getSetCookie().filter(value => value.startsWith(`${name}=`))
  assert.ok(pairs.length === 1 && pairs[0].includes('HttpOnly'), 'Expected one private Session cookie.')
  const pair = pairs[0].split(';')[0]
  assert.ok(pair.length > name.length + 1, 'Expected a nonempty Session cookie.')
  return pair
}

async function request(url, status, init) {
  const response = await fetch(url, { ...init, redirect: 'manual', signal: AbortSignal.timeout(10_000) }).catch(() => {
    throw new Error('Local sign-in request failed.')
  })
  assert.equal(response.status, status, `Unexpected HTTP status at ${url.pathname}.`)
  return response
}

// Playwright errors can include the callback URL. Only report a fixed
// operation name, a bounded failure category and the HTTP status.
class BrowserProbeError extends Error {}

async function browserSignIn(browser, report, kind, identity, challenges) {
  const { origin } = loopback(report.application, '/')
  const entry = report.externalSignIns.find(candidate => candidate.kind === kind)
  const start = loopback(entry.signIn, '/session/sign-in')
  assert.equal(start.origin, origin)
  const context = await browser.newContext({ serviceWorkers: 'block' })
  const page = await context.newPage()
  // Keep the synthetic browser on numeric loopback.
  await context.route('**/*', route => {
    const url = new URL(route.request().url())
    return url.protocol === 'http:' && url.hostname === '127.0.0.1' && url.port ? route.continue() : route.abort()
  })
  await page.goto(start.href)
  const authorize = loopback(page.url(), '/authorize')
  const redirect = new URL('/session/callback', origin).href
  const client = authorize.searchParams.get('client_id')
  const challenge = authorize.searchParams.get('code_challenge')
  assert.ok(client && challenge && !challenges.has(challenge))
  challenges.add(challenge)
  assert.deepEqual(authorize.searchParams.getAll('redirect_uri'), [redirect])
  await page.locator(`input[name="identity"][value="${identity}"]`).check()
  const [response] = await Promise.all([
    page.waitForResponse(item => item.url().split('?')[0] === redirect),
    page.waitForURL(new URL(start.searchParams.get('return') || '/', origin).href),
    page.getByRole('button', { name: 'Sign in', exact: true }).click(),
  ])
  const callback = loopback(response.url(), '/session/callback')
  assert.ok(
    response.status() === 200 &&
      callback.searchParams.get('iss') === authorize.origin &&
      callback.searchParams.has('code'),
  )
  async function call(path, status, body, key) {
    const url = new URL(path, origin)
    assert.equal(url.origin, origin)
    const operation =
      path === '/session/me'
        ? 'Session identity'
        : path === '/api/functions/whoami'
          ? 'caller identity'
          : path.includes('appointments:lookup')
            ? 'appointment lookup'
            : body
              ? 'registry action'
              : 'registry read'
    const result = await page
      .evaluate(
        async ({ path, body, key }) => {
          const answer = await fetch(path, {
            method: body ? 'POST' : 'GET',
            headers: {
              'Registry-Client': 'page',
              ...(body ? { 'Content-Type': 'application/json' } : {}),
              ...(key ? { 'Idempotency-Key': key } : {}),
            },
            body: body ? JSON.stringify(body) : undefined,
            redirect: 'manual',
          })
          if (answer.type === 'opaqueredirect') return { redirected: true }
          return { status: answer.status, data: await answer.json().catch(() => null) }
        },
        { path, body, key },
      )
      .catch(() => {
        throw new BrowserProbeError(`${operation} failed before a response.`)
      })
    if (result.redirected) throw new BrowserProbeError(`${operation} unexpectedly redirected.`)
    if (result.status !== status || !result.data) {
      const format = result.data ? 'JSON' : 'no JSON'
      throw new BrowserProbeError(`${operation} returned HTTP ${result.status} (${format}), expected ${status}.`)
    }
    return result.data
  }
  const me = await call('/session/me', 200)
  const { issuer, subject, signInKind } = await call('/api/functions/whoami', 200)
  assert.ok(
    issuer === authorize.origin &&
      typeof subject === 'string' &&
      subject &&
      subject === me.claims.sub &&
      me.signIn === kind &&
      signInKind === kind,
  )
  return {
    issuer,
    subject,
    client,
    redirect,
    provider: entry.replaces,
    get: call,
    post: (path, body, status, key) => call(path, status, body, key),
    async signOut() {
      await Promise.all([
        page.waitForURL(`${origin}/session/signed-out`),
        page.evaluate(() => {
          const form = document.createElement('form')
          form.action = '/session/sign-out'
          form.method = 'POST'
          document.body.append(form)
          form.submit()
        }),
      ]).catch(() => {
        throw new Error('Browser sign-out failed.')
      })
      // Session's signed-out HTML has default-src 'none'. As in the
      // Session probes, check expiry with this same context's cookie jar.
      const expired = await context.request
        .get(new URL('/session/me', origin).href, {
          maxRedirects: 0,
          failOnStatusCode: false,
        })
        .catch(() => {
          throw new BrowserProbeError('Session expiry check failed before a response.')
        })
      const problem = await expired.json().catch(() => null)
      if (expired.status() !== 401 || problem?.code !== 'session.expired') {
        throw new BrowserProbeError(`Session expiry check failed with HTTP ${expired.status()}.`)
      }
      await context.close()
    },
  }
}
async function nativeSignIn(report, kind, identity, challenges) {
  const { origin } = loopback(report.application, '/')
  const entry = report.externalSignIns.find(candidate => candidate.kind === kind)
  assert.ok(entry?.replaces)
  const start = loopback(entry?.signIn, '/session/sign-in')
  assert.equal(start.origin, origin)
  await request(new URL('/session/me', origin), 401)
  const flow = await request(start, 302)
  const authorize = loopback(flow.headers.get('location'), '/authorize')
  const client = authorize.searchParams.get('client_id')
  assert.ok(client)
  const redirect = new URL('/session/callback', origin).href
  assert.ok(
    authorize.searchParams.getAll('redirect_uri').length === 1 &&
      authorize.searchParams.get('redirect_uri') === redirect,
    'Expected one exact callback.',
  )
  const challenge = authorize.searchParams.get('code_challenge')
  assert.ok(challenge && !challenges.has(challenge), 'Each authorization needs its own PKCE challenge.')
  challenges.add(challenge)
  const picker = await request(authorize, 200)
  const html = await picker.text()
  assert.ok(html.includes(`name="identity" value="${identity}"`), 'Missing synthetic person in picker.')
  const transaction = html.match(/name="transaction" value="([A-Za-z0-9_-]+)"/u)?.[1]
  assert.ok(transaction, 'Missing picker transaction.')
  const selected = await request(new URL('/authorize', authorize), 303, {
    method: 'POST',
    body: new URLSearchParams({ transaction, identity }),
  })
  const callback = loopback(selected.headers.get('location'), '/session/callback')
  assert.ok(
    callback.origin === origin &&
      callback.searchParams.get('iss') === authorize.origin &&
      callback.searchParams.has('code'),
    'The provider must return its code to the calling project.',
  )
  const completed = await request(callback, 200, {
    headers: { Cookie: cookie(flow, `registry-signin-${report.run_id}`) },
  })
  // One closure per login. No cookie jar spans origins or people.
  const name = `registry-session-${report.run_id}`
  const headers = { Cookie: cookie(completed, name), Origin: origin, 'Registry-Client': 'page' }
  const get = async (path, status) => {
    const response = await request(new URL(path, origin), status, { headers })
    return response.json().catch(() => {
      throw new Error(`Invalid JSON at ${path}.`)
    })
  }
  const me = await get('/session/me', 200)
  const { issuer, subject, signInKind } = await get('/api/functions/whoami', 200)
  assert.ok(
    signInKind === kind &&
      me.signIn === kind &&
      issuer === authorize.origin &&
      typeof subject === 'string' &&
      subject.length > 0 &&
      subject === me.claims.sub,
    'The signed-in host caller must match the provider and Session.',
  )
  const audit = join(dirname(report.runtimeConfigs.session), 'session-audit.jsonl')
  const lastPrincipal = async action =>
    (await readCompleteAuditEntries(audit)).findLast(
      entry => entry.phase === 'response' && entry.record.action === action && entry.record.outcome === 'ok',
    )?.record.principalPseudonym
  const principal = await lastPrincipal('sign-in')
  assert.ok(principal, 'Session must audit this sign-in.')
  return {
    redirect,
    provider: entry.replaces,
    async post(path, body, status, key) {
      const url = new URL(path, origin)
      assert.ok(url.origin === origin && url.pathname.startsWith('/local-records/'))
      const response = await request(url, status, {
        method: 'POST',
        headers: { ...headers, 'Content-Type': 'application/json', ...(key ? { 'Idempotency-Key': key } : {}) },
        body: JSON.stringify(body),
      })
      return response.json().catch(() => {
        throw new Error('Invalid BReg response.')
      })
    },
    client,
    issuer,
    subject,
    get,
    async signOut() {
      const ended = await request(new URL('/session/sign-out', origin), 303, { method: 'POST', headers })
      assert.ok(ended.headers.get('location') === '/session/signed-out')
      assert.ok(ended.headers.getSetCookie().some(value => value.startsWith(`${name}=`) && value.includes('Max-Age=0')))
      delete headers.Cookie
      assert.ok((await lastPrincipal('sign-out')) === principal, 'Session must sign out the same person.')
      assert.equal((await get('/session/me', 401)).code, 'session.expired')
    },
  }
}

async function replaceIn(file, from, to) {
  const source = await readFile(file, 'utf8')
  const edited = source.replace(from, to)
  assert.ok(edited !== source, 'Expected a matching sign-in fixture setting.')
  await writeFile(file, edited)
}

export async function stageSignInHosts(root) {
  const example = fileURLToPath(new URL('../examples/service-previews/business-registration/', import.meta.url))
  const register = join(root, 'register')
  const permits = join(root, 'permits')
  const otherProvider = join(root, 'other-provider')
  const otherClient = join(root, 'other-client')
  await cp(example, register, { recursive: true, filter: path => path !== join(example, 'node_modules') })
  // Add a caller observation with no product authority before the fixture
  // computes the Session declaration digest.
  await replaceIn(
    join(register, 'service.yaml'),
    '\nfunctions:\n',
    `
functions:
  whoami:
    callers:
      page: {}
`,
  )
  await mkdir(join(register, 'functions', 'whoami'))
  await writeFile(
    join(register, 'functions', 'whoami', 'index.ts'),
    `import { defineFunction } from '../../generated/server.js'

export default defineFunction('whoami', async (_request, ctx) => {
  if (ctx.caller.kind !== 'person') return new Response(null, { status: 403 })
  const { issuer, subject, signInKind } = ctx.caller.person
  return Response.json({ issuer, subject, signInKind })
})
`,
  )
  await stageEsignetPreview(register, replaceIn)
  await replaceIn(join(register, 'session.yaml'), '  - prefix: /\n', '  - prefix: /\n    match: exact\n')
  await replaceIn(
    join(register, 'session.yaml'),
    '  entries:\n',
    `  entries:
    whoami:
      prefix: /api/functions/whoami
      callers:
        page:
          signIns: [external-registrar, external-applicant]
          roles: []
`,
  )

  // A registrar here is an applicant there. Only the identity inputs agree.
  await cp(register, permits, { recursive: true })
  const plan = join(permits, 'dev.yaml')
  const session = join(permits, 'session.yaml')
  await replaceIn(
    plan,
    '  registrar:\n    subject: 00000000-0000-4000-8000-000000000201',
    '  registrar:\n    subject: 00000000-0000-4000-8000-000000000203',
  )
  await replaceIn(
    join(permits, 'project', 'tests', 'journeys.yaml'),
    /principal: 00000000-0000-4000-8000-000000000201/gu,
    'principal: 00000000-0000-4000-8000-000000000203',
  )
  await replaceIn(
    plan,
    '  applicant:\n    subject: 00000000-0000-4000-8000-000000000203',
    '  applicant:\n    subject: 00000000-0000-4000-8000-000000000201',
  )
  await replaceIn(
    plan,
    'people:\n',
    `people:
  other:
    subject: synthetic-colleague
    client: business-applicant
    roles: [applicant]
`,
  )
  await replaceIn(
    plan,
    '  actors:\n',
    `  actors:
    other:
      breg:
        get: [/v1/records/applications]
`,
  )
  for (const file of [plan, session]) {
    await replaceIn(file, 'urn:example:business-register', 'urn:example:permits')
  }
  await replaceIn(session, /registrar-id\.example\.invalid/gu, 'local-staff.example.invalid')
  await replaceIn(session, 'clientId: registration-pages', 'clientId: local-staff-pages')
  await replaceIn(session, /applicant-id\.example\.invalid/gu, 'registrar-id.example.invalid')
  await replaceIn(session, 'clientId: applicant-pages', 'clientId: registration-pages')
  await cp(permits, otherProvider, { recursive: true })
  await cp(permits, otherClient, { recursive: true })
  await replaceIn(join(otherProvider, 'session.yaml'), /registrar-id\.example\.invalid/gu, 'unrelated.example.invalid')
  await replaceIn(join(otherClient, 'session.yaml'), 'clientId: registration-pages', 'clientId: different-pages')
  await stageAppointments(register)
  return { register, permits, otherProvider, otherClient }
}

// macOS's default temporary path can exceed the Unix socket path limit.
export function signInTempPrefix(platform, parent) {
  const prefix = join(parent, 'rs-sign-in-')
  const socket = join(`${prefix}XXXXXX`, 'state', 'a'.repeat(32), 'sign-in.sock')
  return Buffer.byteLength(socket) + 1 <= (platform === 'darwin' ? 104 : 108) ? prefix : '/tmp/rs-sign-in-'
}

// Fixed product text that names a cause. The rest of a report can hold paths and names.
const failureCauses = [
  'exited before readiness', 'did not become ready', 'address already in use', 'PostgreSQL provisioning failed',
  'lost its supervisor', 'a live development run holds this project', 'could not be recovered',
]

// Name a failed rstack command by its exit, error class and known cause.
export function devFailure(action, error, seconds) {
  let report
  try {
    report = JSON.parse(error.stdout)?.error
  } catch {
    // A command that ended early has no report.
  }
  const ended = typeof error.code === 'number' ? `exit ${error.code}`
    : [error.code, error.signal].find(value => /^[A-Z][A-Z0-9_]*$/u.test(value ?? '')) ?? 'unknown end'
  const kind = ['domain', 'usage', 'operational'].find(name => name === report?.class)
  const causes = failureCauses.filter(cause => typeof report?.message === 'string' && report.message.includes(cause))
  return `rstack dev ${action} failed after ${seconds} s (${[ended, kind, ...causes].filter(Boolean).join('; ')}).`
}

export async function sharedSignInPreview(rstack, tarball, browser) {
  const challenges = new Set()
  async function signIn(report, kind, identity) {
    if (browser)
      return browserSignIn(browser, report, kind, identity, challenges).catch(error => {
        if (error instanceof BrowserProbeError) throw error
        throw new Error('Browser sign-in failed.')
      })
    return nativeSignIn(report, kind, identity, challenges)
  }
  const archive = await previewClientArchive(tarball)
  // npm must see the same canonical project path as the preview supervisor.
  const prefix = signInTempPrefix(process.platform, await realpath(tmpdir()))
  const root = await realpath(await mkdtemp(prefix))
  const installRoot = join(root, 'empty-install')
  const env = { ...process.env, RSTACK_DEV_STATE_DIR: join(root, 'state') }
  delete env.RSTACK_DEV_DATABASE_URL
  delete env.RSTACK_DEV_DATABASE_CA
  const execute = promisify(execFile)
  delete env.RSTACK_DEV_SHARED_SIGN_IN
  const dev = async (sharing, action, ...args) => {
    // Keep subprocess output out of failures, including invalid JSON.
    let result
    const started = performance.now()
    try {
      result = await execute(rstack, ['--install-root', installRoot, 'dev', action, ...args, '--format', 'json'], {
        env: sharing ? { ...env, RSTACK_DEV_SHARED_SIGN_IN: sharing } : env,
        timeout: 240_000,
      })
    } catch (error) {
      // A failed startup journey can leave a ready supervisor to stop.
      if (action !== 'start' || error.code !== 1)
        throw new Error(devFailure(action, error, Math.round((performance.now() - started) / 1000)))
      result = error
    }
    try {
      return JSON.parse(result.stdout)
    } catch {
      throw new Error(`rstack dev ${action} returned an invalid report.`)
    }
  }
  const retained = new Map()
  let pending = 0
  async function run(project, check, { retain = false, resumed = false, sharing, expectRefusal = false } = {}) {
    let keep = false
    pending++
    const report = await dev(sharing, 'start', project, '--ttl', '15m')
    if (report.status === 'refused' && !report.run_id) {
      pending--
      assert.ok(
        expectRefusal &&
          report.error?.class === 'domain' &&
          report.error.message.includes("retained project's synthetic sign-in binding"),
        'Expected a retained identity refusal before journey processing.',
      )
      return
    }
    assert.ok(report.status === 'ready' && /^[a-f0-9]{32}$/u.test(report.run_id), 'Expected a ready host.')
    retained.delete(project)
    try {
      assert.ok(!expectRefusal, 'A changed applicant client must refuse the retained start.')
      // A retained volume skips precisely the previously applied journey.
      assert.equal(report.scenarios.length, 1)
      const [journey] = report.scenarios
      assert.equal(journey.id, 'seed-startup-business')
      assert.equal(journey.result, resumed ? 'skipped' : 'passed')
      if (resumed) assert.deepEqual(journey.steps, [])
      await check(report)
      keep = retain
    } finally {
      const stopped = await dev(undefined, 'stop', report.run_id, ...(keep ? [] : ['--clean']))
      assert.ok(keep ? !stopped.cleaned : stopped.cleaned)
      if (keep) retained.set(project, report.run_id)
      pending--
    }
  }
  try {
    await mkdir(installRoot, { mode: 0o700 })
    const hosts = await stageSignInHosts(root)
    for (const project of Object.values(hosts)) {
      await stagePreviewClient(project, archive, { pin: true })
      await execute('npm', ['ci', '--prefix', project, '--ignore-scripts', '--no-audit', '--no-fund']).catch(() => {
        throw new Error('Could not install the staged preview client.')
      })
    }
    // Stop only the host. Both run wrappers later clean their ended runs by ID.
    async function stopHostFirst(hostId, joiningId) {
      const joiningRuns = async () => {
        const status = await dev(undefined, 'status', hosts.permits)
        assert.equal(status.status, 'complete')
        return status.runs
      }
      assert.ok((await joiningRuns()).some(run => run.run_id === joiningId && run.status === 'ready'))
      const stopped = await dev(undefined, 'stop', hostId)
      assert.equal(stopped.status, 'stopped')
      const deadline = Date.now() + 60_000
      while ((await joiningRuns()).length > 0) {
        assert.ok(Date.now() < deadline, 'The joining preview stayed live after its host stopped.')
        await delay(250)
      }
    }
    await independentSignIns(hosts, run, signIn, stopHostFirst)
    return { name: 'shared-sign-in', signIns: challenges.size }
  } finally {
    // If an assertion fails between a retained stop and its restart, clean
    // that ended run by ID before removing its private state directory.
    if (pending === 0) {
      for (const id of retained.values()) {
        const stopped = await dev(undefined, 'stop', id, '--clean')
        assert.ok(stopped.cleaned)
      }
      await rm(root, { recursive: true })
    } else console.error(`Could not confirm a clean stop. Preserved private development state in ${root}.`)
  }
}

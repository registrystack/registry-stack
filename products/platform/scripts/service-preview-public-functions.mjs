import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdir, readdir, readFile, writeFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { setTimeout as wait } from 'node:timers/promises'

const serviceId = 'public-services'
const registryAudience = 'urn:example:public-services:directory'
const bookingAudience = 'urn:example:public-services:booking'
const visibleName = 'Cedar Books'
const withheldName = 'Hidden Registry Fixture'
const withheldCode = 'withheld-code-canary'
const trace = '00-' + 'e'.repeat(32) + '-' + 'f'.repeat(16) + '-01'
const visitorAddress = '192.0.2.55'
const visitorCanaries = ['visitor-canary', trace, visitorAddress]
const registrySource = new URL('../../../crates/registry-breg/tests/fixtures/public-read-ceiling/registry.yaml', import.meta.url)

const client = role => `${serviceId}-functions-${role}`
const scope = { 'registry-read': 'registry.read', 'schedule-read': 'booking:public-availability' }
const file = value => JSON.stringify(value, null, 2) + '\n'

export async function stagePublicFunctionsPreview(project, generateSchedule) {
  const service = {
    apiVersion: 'id.registrystack.org/formats/rstack/service/v1alpha1', kind: 'RStackService',
    service: { manifest: 'manifest.yaml', publicService: serviceId },
    products: { breg: { projects: { directory: { path: 'directory' } } }, booking: { path: 'booking' } },
    session: 'session.yaml', ui: { project: 'ui', output: 'dist' },
    roles: {
      'registry-read': { actorKind: 'service', accessProfiles: { breg: ['reader'] } },
      'schedule-read': { actorKind: 'service', accessProfiles: { booking: ['availability'] } },
      staff: { actorKind: 'human', accessProfiles: { breg: ['operator'] } },
    },
    functions: {
      search: { callers: { public: {} }, asService: { role: 'registry-read', products: ['directory'] } },
      slots: { callers: { public: {} }, asService: { role: 'schedule-read', products: ['booking'] } },
      staff: { callers: { page: { roles: ['staff'] } }, asCaller: ['directory'] },
    },
  }
  const dev = {
    apiVersion: 'id.registrystack.org/formats/rstack/dev/v1alpha1', kind: 'RStackDev', issuer: 'run',
    audiences: { directory: registryAudience, booking: bookingAudience },
    journeyFile: 'dev-journeys.yaml',
    people: { staff: { subject: '00000000-0000-4000-8000-000000000101', client: 'staff-client', roles: ['staff'] } },
    preview: { page: '/public/index.html', actors: { staff: { breg: { get: ['/v1/records/items'] } } } },
  }
  const serviceContent = file(service)
  const session = {
    apiVersion: 'id.registrystack.org/formats/platform/session-runtime/v1alpha1', kind: 'PlatformSessionRuntimeConfig',
    personAudience: registryAudience,
    personRoles: { staff: { audience: registryAudience, scope: 'registry.operate' } },
    signIns: { staff: { clientId: 'native-staff', clientSecretRef: 'secret:file/staff-client', scopes: ['registry.operate'] } },
    pages: [{ prefix: '/public/', public: true }, { prefix: '/staff/index.html', signIn: 'staff' }],
    modules: [
      { id: 'directory', product: 'breg', audience: registryAudience, prefix: '/registry/directory/', signIns: ['staff'] },
      { id: 'booking', product: 'booking', audience: bookingAudience, prefix: '/registry/booking/', signIns: [] },
    ],
    functions: {
      serviceId,
      declarationDigest: 'sha256:' + createHash('sha256').update(serviceContent).digest('hex'),
      serviceIdentities: [['registry-read', 'directory'], ['schedule-read', 'booking']].map(([role, product]) => ({
        role, clientId: client(role), signingKeyRef: `secret:file/${role}`, requiredScopes: { [product]: [scope[role]] },
      })),
      entries: {
        search: {
          prefix: '/api/functions/search', callers: { public: {} }, asCaller: [],
          asService: { role: 'registry-read', products: [{ product: 'directory', module: 'directory' }] },
        },
        slots: {
          prefix: '/api/functions/slots', callers: { public: {} }, asCaller: [],
          asService: { role: 'schedule-read', products: [{ product: 'booking', module: 'booking' }] },
        },
        staff: {
          prefix: '/api/functions/staff', callers: { page: { signIns: ['staff'], roles: ['staff'] } },
          asCaller: [{ product: 'directory', module: 'directory' }],
        },
      },
    },
  }
  const journeys = {
    apiVersion: 'id.registrystack.org/formats/rstack/journeys/v1alpha1', kind: 'RStackJourneys',
    journeys: [{ id: 'seed-directory', steps: [true, false].map(published => ({
      id: published ? 'seed-public' : 'seed-withheld', product: 'breg', as: 'staff', method: 'POST',
      path: '/v1/records/items', headers: { 'Idempotency-Key': `public-fixture-${published}` },
      body: { data: { label: published ? visibleName : withheldName, code: `${withheldCode}-${published}`, published } },
      expect: { status: 201 },
    })) }],
  }
  const registryJourneys = {
    apiVersion: 'id.registrystack.org/formats/breg/journeys/v1', kind: 'BRegJourneys',
    journeys: [{ id: 'public-directory-model', steps: [{
      id: 'create-item', actor: 'staff', recordType: 'item', accessProfile: 'operator',
      claims: { principal: '00000000-0000-4000-8000-000000000101', scopes: ['registry.operate'], actorKind: 'human' },
      request: { type: 'create', data: { label: visibleName, code: withheldCode, published: true } },
      expect: { outcome: 'success', status: 201, fields: { label: visibleName, published: true } },
    }] }],
  }
  const registry = (await readFile(registrySource, 'utf8'))
    .replace('\ndatasets:', '\npackage:\n  sourceRevision: public-directory-fixture-1\ndatasets:')
    .replace('requesterClients: [portal]', `requesterClients: [${client('registry-read')}]`)
    .replace('  operator:\n    principalClaim:', '  operator:\n    actorKind: human\n    principalClaim:')
  assert.ok(registry.includes(client('registry-read')) && registry.includes('actorKind: human'))
  const definition = `import { defineFunction } from '../../generated/server.js'\n`
  const files = {
    'manifest.yaml': file({ public_services: [{ id: serviceId, title: 'Search the directory and check appointment times' }] }),
    'service.yaml': serviceContent, 'dev.yaml': file(dev), 'session.yaml': file(session), 'dev-journeys.yaml': file(journeys),
    'directory/registry.yaml': registry,
    'directory/tests/journeys.yaml': file(registryJourneys),
    'ui/public/public/index.html': '<!doctype html><html lang="en"><title>Public services</title><h1>Public services</h1></html>',
    'ui/public/staff/index.html': '<!doctype html><html lang="en"><title>Staff sign-in</title><h1>Staff services</h1></html>',
    'ui/src/page.ts': 'export {}\n',
    'functions/search/index.ts': definition + `import { RegistryError } from '@registrystack/client/core'\n
    export default defineFunction('search', async (request, ctx) => {
      ctx.log.info('public-handler-visitor-canary')
      const query = new URL(request.url).searchParams
      const label = query.get('name')
      const directory = ctx.asService.directory
      try {
        if (query.has('code') || label === null || label === 'Ce') {
          // Use the fixed wire operation for these fixture probes so BReg checks the filters.
          const queryOptions = query.has('code')
            ? { accessProfile: 'reader' as const, $filter: "code eq 'visitor-canary'" }
            : label === 'Ce'
              ? { accessProfile: 'reader' as const, $filter: "label eq 'Ce'" }
              : { accessProfile: 'reader' as const }
          const answer = await directory.call('records.item.list', { query: queryOptions, accept: 'application/json' })
          return Response.json(answer.data)
        }
        const answer = await directory.list('item', { accessProfile: 'reader', where: { label } })
        return Response.json(answer, { headers: { 'set-cookie': 'public-fixture=blocked', 'cache-control': 'public, max-age=60' } })
      } catch (error) {
        if (error instanceof RegistryError && error.status === 400
          && (error.code === 'query.filter-required' || error.code === 'query.invalid')) {
          if (query.has('fallback')) return Response.json({ fallback: true })
          return Response.json({ code: error.code }, { status: 400 })
        }
        throw error
      }
    })\n`,
    'functions/slots/index.ts': definition + `export default defineFunction('slots', async (request, ctx) => {
      const query = new URL(request.url).searchParams
      const booking = ctx.asService.booking
      const time = { start: query.get('start')!, end: query.get('end')! }
      switch (query.get('probe')) {
        case 'catalogue': await booking.call('listOfferings'); break
        case 'appointment': await booking.call('getAppointment', { path: { appointmentId: '00000000-0000-4000-8000-000000000001' } }); break
        case 'release': await booking.call('releaseHold', { path: { holdId: '00000000-0000-4000-8000-000000000001' } }); break
        case 'preview': await booking.call('previewAvailability', { body: { offering: 'registry-update-30', start: time.start } }); break
      }
      const answer = await booking.call('searchAvailability', { query: { offering: 'registry-update-30', ...time, limit: 2 } })
      return Response.json(answer.data)
    })\n`,
    'functions/staff/index.ts': definition + `export default defineFunction('staff', async (_request, ctx) => {
      const answer = await ctx.asCaller.directory.list('item', { accessProfile: 'operator' })
      return Response.json(answer)
    })\n`,
  }
  for (const [name, content] of Object.entries(files)) {
    const path = join(project, name)
    await mkdir(dirname(path), { recursive: true })
    await writeFile(path, content)
  }
  await generateSchedule(join(project, 'booking'))
}

async function verifyPublicAudit(report) {
  const journal = join(dirname(report.runtimeConfigs.session), 'session-audit.jsonl')
  const session = JSON.parse(await readFile(report.runtimeConfigs.session, 'utf8'))
  const declarationDigest = session.functions.declarationDigest.replace(/^sha256:/u, '')
  // The preview driver exercises a foreign origin through the application URL before the journey.
  const expected = new Map([
    ['search:served', 4], ['search:refused-by-product', 3], ['search:refused-at-admission', 1],
    ['slots:served', 1], ['slots:refused-by-product', 4],
  ])
  const deadline = Date.now() + 80_000
  do {
    const audit = await readFile(journal, 'utf8')
    const entries = audit.split('\n').slice(0, -1).map(line => JSON.parse(line))
    const counts = new Map()
    for (const { schema, record } of entries) {
      if (schema !== 'registry-session-public-audit/v1') continue
      assert.deepEqual(Object.keys(record).sort(), ['count', 'declarationDigest', 'function', 'outcome', 'windowEnd', 'windowStart'])
      assert.equal(record.windowStart % 60, 0)
      assert.equal(record.windowEnd - record.windowStart, 60)
      assert.equal(record.declarationDigest, declarationDigest)
      assert.ok(Number.isInteger(record.count) && record.count > 0)
      const key = record.function + ':' + record.outcome
      counts.set(key, (counts.get(key) ?? 0) + record.count)
    }
    if (counts.size === expected.size && [...expected].every(([key, count]) => counts.get(key) === count)) {
      for (const log of [journal, ...(await readdir(report.logs)).filter(name => name.endsWith('.log')).map(name => join(report.logs, name))]) {
        const text = await readFile(log, 'utf8')
        assert.ok(visitorCanaries.every(canary => !text.includes(canary)), 'A log retained a public request canary.')
      }
      return
    }
    await wait(250)
  } while (Date.now() <= deadline)
  assert.fail('Session did not write the expected bounded public function counts.')
}

export async function publicFunctionsPreview(browser, origin, _journey, report) {
  const context = await browser.newContext()
  try {
    const page = await context.newPage()
    const publicPage = new URL('/public/index.html', origin).href
    const publicGet = await page.goto(publicPage)
    assert.ok(publicGet)
    assert.equal(publicGet.status(), 200)
    assert.match(publicGet.headers()['content-type'], /^text\/html/u)
    assert.equal(publicGet.headers()['cache-control'], 'no-store')
    const publicHead = await context.request.head(publicPage)
    assert.equal(publicHead.status(), publicGet.status())
    assert.equal(publicHead.headers()['content-type'], publicGet.headers()['content-type'])
    assert.equal(publicHead.headers()['cache-control'], 'no-store')
    assert.equal((await publicHead.body()).byteLength, 0)
    await page.getByRole('heading', { name: 'Public services' }).waitFor()
    assert.equal(page.url(), publicPage)
    assert.deepEqual(await context.cookies(), [])
    const functionCall = (name, query = {}, headers = {}) => page.evaluate(async ({ name, query, headers }) => {
      const response = await fetch('/api/functions/' + name + '?' + new URLSearchParams(query), { headers })
      return { status: response.status, headers: Object.fromEntries(response.headers), body: await response.json() }
    }, { name, query, headers })

    const listed = await functionCall('search', { name: visibleName }, { traceparent: trace, baggage: 'public-fixture=visitor-canary' })
    assert.equal(listed.status, 200)
    assert.equal(listed.headers['cache-control'], 'no-store')
    for (const header of ['set-cookie', 'traceparent', 'registry-call-id', 'registry-function-outcome']) {
      assert.equal(listed.headers[header], undefined, header)
    }
    assert.deepEqual(await context.cookies(), [])
    const json = JSON.stringify(listed.body)
    assert.match(json, /Cedar Books/u)
    assert.doesNotMatch(json, /Hidden Registry Fixture|withheld-code-canary|published/u)
    assert.equal(listed.body.count, undefined)
    const hidden = await functionCall('search', { name: withheldName })
    assert.equal(hidden.status, 200)
    assert.doesNotMatch(JSON.stringify(hidden.body), /Hidden Registry Fixture/u)
    for (const [filter, code] of [[{ name: 'Ce' }, 'query.filter-required'], [{}, 'query.filter-required'], [{ code: 'visitor-canary' }, 'query.invalid']]) {
      const refused = await functionCall('search', filter)
      assert.equal(refused.status, 400, code)
      assert.equal(refused.body.code, code)
      assert.equal(refused.headers['cache-control'], 'no-store')
    }
    const fallback = await functionCall('search', { name: 'Ce', fallback: '1' })
    assert.equal(fallback.status, 200)
    assert.deepEqual(fallback.body, { fallback: true })

    const start = new Date(Date.now() + 2 * 86400_000)
    const end = new Date(start.valueOf() + 7 * 86400_000)
    const span = { start: start.toISOString(), end: end.toISOString() }
    const available = await functionCall('slots', span)
    assert.equal(available.status, 200)
    assert.equal(available.headers['cache-control'], 'no-store')
    assert.ok(available.body.items.length > 0 && available.body.items.length <= 2)
    for (const probe of ['catalogue', 'appointment', 'release', 'preview']) {
      const refused = await functionCall('slots', { ...span, probe })
      assert.equal(refused.status, 403, probe)
    }

    const unsignedStaff = await functionCall('staff', {}, { 'registry-client': 'page' })
    assert.equal(unsignedStaff.status, 401)

    const staffPage = new URL('/staff/index.html', origin).href
    await page.goto(staffPage)
    const picker = page.locator('input[name="identity"][value="staff"]')
    await picker.check()
    assert.equal(await page.locator('input[name="identity"]').count(), 1)
    await Promise.all([
      page.waitForURL(staffPage),
      page.getByRole('button', { name: 'Sign in', exact: true }).click(),
    ])
    await page.getByRole('heading', { name: 'Staff services' }).waitFor()
    const signed = await functionCall('staff', {}, { 'registry-client': 'page' })
    assert.equal(signed.status, 200)
    assert.match(JSON.stringify(signed.body), /Hidden Registry Fixture/u)
    const withCookie = await functionCall('search', { name: withheldName })
    assert.deepEqual(withCookie.body, hidden.body)
    assert.equal(withCookie.status, hidden.status)
    await Promise.all([
      page.waitForURL(new URL('/session/signed-out', origin).href),
      page.evaluate(() => {
        const form = document.createElement('form')
        form.action = '/session/sign-out'
        form.method = 'POST'
        document.body.append(form)
        form.submit()
      }),
    ])
    const loggedOut = await context.request.get(new URL('/api/functions/staff', origin).href, {
      headers: { 'registry-client': 'page' },
    })
    assert.equal(loggedOut.status(), 401)
    const returnLink = page.getByRole('link', { name: 'Return to service' })
    const signIn = new URL(await returnLink.getAttribute('href'), origin)
    assert.equal(signIn.pathname, '/session/sign-in')
    const destination = new URL(signIn.searchParams.get('return'), origin).href
    assert.equal(destination, staffPage)
    await returnLink.click()
    await picker.check()
    await Promise.all([
      page.waitForURL(destination),
      page.getByRole('button', { name: 'Sign in', exact: true }).click(),
    ])
    assert.equal(await page.getByRole('heading', { name: 'Staff services' }).count(), 1)
    assert.equal((await functionCall('staff', {}, { 'registry-client': 'page' })).status, 200)
    await verifyPublicAudit(report)
    return { publicDirectory: true, publicAvailability: true, signedStaffAtSameAddress: true, aggregateAudit: true }
  } finally {
    await context.close()
  }
}

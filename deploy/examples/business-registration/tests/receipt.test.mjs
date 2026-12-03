import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { BrowserAuthorizationHeaders } from './browser-authorization.mjs'
import { assertReceipt } from './receipt.mjs'

const baseline = {
  distinctSubjects: true,
  separateContexts: true,
  assetSha256: Object.fromEntries(['index.html', 'app.js', 'service.css'].map(name => [name, 'a'.repeat(64)])),
  formSubmissions: [200, 200],
  owningRecordReads: [200, 200],
  first: { signOut: 303, recordAfterSignOut: 401, staleCookieSent: true, staleCookie: 401, signInRequired: true },
  second: { sameSubjectAfterFirstSignOut: true, owningRead: 200 },
  noBrowserAuthorizationHeader: true,
}

const casework = {
  reviewerSignIns: 1,
  authorizedAudiences: ['urn:example:business-register', 'urn:example:standalone-decision'],
  sameReviewerSubject: true,
  businessRead: 200,
  caseworkRead: 200,
  reviewerAdminRefusal: { status: 403, code: 'profile.not-authorized' },
  citizenCaseworkRefusal: { status: 403, code: 'profile.not-authorized' },
  noBrowserAuthorizationHeader: true,
}

test('baseline receipt pins the two registrar sessions and logout', () => {
  assertReceipt('breg', baseline)
  assert.throws(() => assertReceipt('unknown', baseline))
  for (const [key, value] of Object.entries({
    distinctSubjects: false,
    separateContexts: false,
    assetSha256: { ...baseline.assetSha256, 'app.js': 'unverified' },
    formSubmissions: [200, 400],
    owningRecordReads: [200, 403],
    first: { ...baseline.first, staleCookie: 200 },
    second: { ...baseline.second, owningRead: 401 },
    noBrowserAuthorizationHeader: false,
  })) {
    assert.throws(() => assertReceipt('breg', { ...baseline, [key]: value }), key)
  }
})

test('the receipt command checks files when invoked through a symlink', () => {
  const scratch = mkdtempSync(join(tmpdir(), 'reference-receipt-'))
  try {
    const link = join(scratch, 'receipt.mjs')
    const report = join(scratch, 'report.json')
    symlinkSync(fileURLToPath(new URL('./receipt.mjs', import.meta.url)), link)
    writeFileSync(report, JSON.stringify(casework))
    assert.equal(spawnSync(process.execPath, [link, 'casework', report]).status, 0)
    writeFileSync(report, '{}')
    assert.equal(spawnSync(process.execPath, [link, 'casework', report]).status, 1)
  } finally {
    rmSync(scratch, { recursive: true })
  }
})

test('Casework receipt pins both positive reads and product refusals', () => {
  assertReceipt('casework', casework)
  for (const [key, value] of Object.entries({
    reviewerSignIns: 2,
    authorizedAudiences: ['urn:example:business-register'],
    sameReviewerSubject: false,
    businessRead: 401,
    caseworkRead: 401,
    reviewerAdminRefusal: { status: 403, code: 'session.forbidden' },
    citizenCaseworkRefusal: { status: 403, code: 'session.forbidden' },
    noBrowserAuthorizationHeader: false,
  })) {
    assert.throws(() => assertReceipt('casework', { ...casework, [key]: value }), key)
  }
})

function observedRequest(inspect, method = 'GET', resourceType = 'document') {
  return {
    method: () => method,
    resourceType: () => resourceType,
    headerValue(name) {
      assert.equal(name, 'authorization')
      return inspect()
    },
  }
}

test('browser authorization inspection accepts resolved null for every request', async () => {
  const headers = new BrowserAuthorizationHeaders()
  headers.observe(observedRequest(async () => null))
  headers.observe(observedRequest(async () => null, 'POST', 'fetch'))
  await headers.assertAbsent()
})

test('an unresolved browser authorization inspection fails at the aggregate deadline', { timeout: 1_000 }, async () => {
  const headers = new BrowserAuthorizationHeaders()
  headers.observe(observedRequest(async () => null))
  headers.observe(observedRequest(() => new Promise(() => {}), 'POST', 'fetch'))
  await assert.rejects(headers.assertAbsent(20), {
    message: 'request #2 (POST fetch): Authorization header inspection pending after 20 ms',
  })
})

test('browser authorization inspection reports every failure using request metadata', { timeout: 1_000 }, async () => {
  const headers = new BrowserAuthorizationHeaders()
  headers.observe(observedRequest(async () => ''))
  headers.observe(observedRequest(async () => { throw new Error('inspection failed') }, 'POST', 'fetch'))
  headers.observe(observedRequest(() => new Promise(() => {}), 'GET', 'stylesheet'))
  headers.observe(observedRequest(async () => null))
  await new Promise(setImmediate)
  await assert.rejects(headers.assertAbsent(20), {
    message: [
      'request #1 (GET document): Authorization header present',
      'request #2 (POST fetch): Authorization header inspection rejected',
      'request #3 (GET stylesheet): Authorization header inspection pending after 20 ms',
    ].join('\n'),
  })
})

test('browser authorization inspection includes requests observed while it waits', { timeout: 1_000 }, async () => {
  const headers = new BrowserAuthorizationHeaders()
  const first = Promise.withResolvers()
  headers.observe(observedRequest(() => first.promise))
  const checked = headers.assertAbsent()
  headers.observe(observedRequest(async () => '', 'POST', 'fetch'))
  first.resolve(null)
  await assert.rejects(checked, {
    message: 'request #2 (POST fetch): Authorization header present',
  })
})

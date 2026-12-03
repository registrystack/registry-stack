import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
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

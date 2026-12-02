import assert from 'node:assert/strict'
import { test } from 'node:test'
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

test('baseline receipt pins the stale-cookie refusal', () => {
  assertReceipt('breg', baseline)
  assert.throws(() => assertReceipt('breg', { ...baseline, first: { ...baseline.first, staleCookie: 200 } }))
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

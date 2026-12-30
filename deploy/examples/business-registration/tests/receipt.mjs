import assert from 'node:assert/strict'
import { realpathSync } from 'node:fs'
import { readFile } from 'node:fs/promises'
import { pathToFileURL } from 'node:url'
import { assertBrowserAuthorizationEvidence, BrowserAuthorizationError, browserAuthorizationReceiptRows, readBrowserAuthorizationRecords } from './browser-authorization.mjs'
import { maxBrowserEvidenceRows } from './browser-edge.mjs'

const refusal = { status: 403, code: 'profile.not-authorized' }

export function assertReceipt(profile, receipt) {
  assert.equal(receipt.noBrowserAuthorizationHeader, true)
  assertBrowserAuthorizationEvidence(receipt.browserAuthorization)
  if (profile === 'casework') {
    assert.equal(receipt.reviewerSignIns, 1)
    assert.deepEqual(receipt.authorizedAudiences, [
      'urn:example:business-register',
      'urn:example:standalone-decision',
    ])
    assert.equal(receipt.sameReviewerSubject, true)
    assert.equal(receipt.businessRead, 200)
    assert.equal(receipt.caseworkRead, 200)
    assert.equal(receipt.producerRead, 200)
    assert.deepEqual(receipt.review, {
      claim: 200, context: 200, decision: 204, task: 200, ownDecisions: 200, sameReceipt: true,
      recoveredAfterReload: true, decisionPosts: 1,
    })
    assert.deepEqual(receipt.reviewerAdminRefusal, refusal)
    assert.deepEqual(receipt.citizenCaseworkRefusal, refusal)
    return
  }
  assert.equal(profile, 'breg')
  assert.equal(receipt.distinctSubjects, true)
  assert.equal(receipt.separateContexts, true)
  for (const asset of ['index.html', 'app.js', 'service.css']) {
    assert.match(receipt.assetSha256[asset], /^[a-f0-9]{64}$/u)
  }
  assert.deepEqual(receipt.formSubmissions, [200, 200])
  assert.deepEqual(receipt.owningRecordReads, [200, 200])
  assert.deepEqual(receipt.first, {
    signOut: 303, recordAfterSignOut: 401, staleCookieSent: true, staleCookie: 401, signInRequired: true,
  })
  assert.deepEqual(receipt.second, { sameSubjectAfterFirstSignOut: true, owningRead: 200 })
}

if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  const [profile, path, edgePath] = process.argv.slice(2)
  const receipt = JSON.parse(await readFile(path, 'utf8'))
  assertReceipt(profile, receipt)
  if (edgePath) {
    const recordedRequests = browserAuthorizationReceiptRows(await readBrowserAuthorizationRecords(edgePath, maxBrowserEvidenceRows))
    const evidence = receipt.browserAuthorization
    assertBrowserAuthorizationEvidence({ ...evidence, recordedRequests })
    if (recordedRequests.length !== evidence.recordedRequests.length
      || recordedRequests.some((row, index) => row.id !== evidence.recordedRequests[index].id)) {
      throw new BrowserAuthorizationError('Browser edge records changed after browser finalization.')
    }
  }
}

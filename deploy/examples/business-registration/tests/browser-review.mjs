import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'

// Follow the installed starter's authored decision on the single seeded task.
// The browser receives no producer credential. Neither write is retried.
export async function reviewSeededTask(send, { task, submission, decision, reviewer, accepted }, decide = send) {
  const path = 'review-tasks/' + encodeURIComponent(task.taskId)
  const staff = '?accessProfile=staff'
  const exactTask = body => {
    assert.equal(body.taskId, task.taskId)
    assert.equal(body.requestId, task.requestId)
    assert.equal(body.requesterReference, submission.requesterReference)
    assert.deepEqual(body.subject, submission.subject)
  }
  const headers = revision => ({ 'If-Match': '"' + revision + '"', 'Idempotency-Key': randomUUID() })
  assert.equal(task.requestId, accepted.requestId)
  assert.equal(accepted.policy.id, submission.policy.id)
  assert.ok(typeof accepted.policy.version === 'string' && accepted.policy.version.length > 0)
  assert.match(accepted.policy.digest, /^sha256:[0-9a-f]{64}$/u)
  assert.deepEqual(accepted.subject, submission.subject)
  assert.match(accepted.submissionDigest, /^sha256:[0-9a-f]{64}$/u)
  exactTask(task)
  assert.equal(task.state, 'open')
  assert.equal(task.heldByCaller, false)
  assert.ok(Number.isSafeInteger(task.revision) && task.revision > 0)
  assert.equal(decision.type, 'answer')
  assert.ok(typeof decision.outcome === 'string' && decision.outcome.length > 0)
  const claim = await send(path + '/claim' + staff, { method: 'POST', headers: headers(task.revision) })
  assert.equal(claim.status, 200)
  exactTask(claim.body)
  assert.equal(claim.body.queue, task.queue)
  assert.equal(claim.body.revision, task.revision + 1)
  assert.equal(claim.body.heldByCaller, true)
  assert.deepEqual(claim.body.state, { held: { holder: reviewer } })

  const context = await send(path + '/context' + staff)
  assert.equal(context.status, 200)
  exactTask(context.body)
  assert.deepEqual(context.body.context, submission.context)
  const { policy, policyClosure } = context.body
  assert.deepEqual(policy, accepted.policy)
  assert.deepEqual(policyClosure.identity, policy)
  assert.equal(policyClosure.purpose, decision.type)
  assert.ok(policyClosure.outcomes.some(item => item.id === decision.outcome))
  const answer = await decide(path + '/decisions' + staff, {
    method: 'POST',
    headers: { ...headers(claim.body.revision), 'Content-Type': 'application/json' },
    body: JSON.stringify({ decision }),
  })
  assert.equal(answer.status, 204)

  // Rediscover the work as the reviewer, without navigating by a cached task ID.
  const own = await send('review-tasks/own-decisions?queue=' + encodeURIComponent(task.queue) + '&accessProfile=staff')
  assert.equal(own.status, 200)
  assert.equal(own.body.status, 'complete')
  assert.equal(own.body.nextCursor ?? null, null)
  assert.equal(own.body.items.length, 1)
  const [item] = own.body.items
  assert.equal(item.taskId, task.taskId)
  assert.equal(item.requestId, task.requestId)
  assert.equal(item.queue, task.queue)
  assert.equal(item.requesterReference, submission.requesterReference)
  assert.ok(item.decisionReceipt)

  const settled = await send('review-tasks/' + encodeURIComponent(item.taskId) + staff)
  assert.equal(settled.status, 200)
  exactTask(settled.body)
  assert.equal(settled.body.queue, task.queue)
  assert.equal(settled.body.state, 'decided')
  assert.equal(settled.body.decidedByCaller, true)
  const receipt = settled.body.decisionReceipt
  assert.deepEqual(receipt.policy, policy)
  assert.equal(receipt.decision, decision.type)
  assert.equal(receipt.outcome, decision.outcome)
  assert.ok(typeof receipt.decidedAt === 'string' && Number.isFinite(Date.parse(receipt.decidedAt)))

  assert.deepEqual(item.decisionReceipt, receipt)
  return {
    claim: claim.status, context: context.status, decision: answer.status,
    task: settled.status, ownDecisions: own.status, sameReceipt: true,
  }
}

// The page submits once and never consumes the reply. Playwright independently
// witnesses the exact POST and its 204. Reload the page before any recovery GET.
export async function reviewAfterReload({ page, origin, sessionIdentity }, send, input) {
  let decisionPosts = 0
  const observe = request => {
    const url = new URL(request.url())
    if (url.origin === origin && request.method() === 'POST'
      && /^\/casework\/v1\/review-tasks\/[^/]+\/decisions$/u.test(url.pathname)) decisionPosts++
  }
  const decide = async (path, options) => {
    const route = '/casework/v1/' + path
    const [reply] = await Promise.all([
      page.waitForResponse(r => r.url() === origin + route && r.request().method() === 'POST'),
      page.evaluate(({ route, options }) => {
        void fetch(route, { ...options, cache: 'no-store', headers: { 'Registry-Client': 'page', ...options.headers } })
      }, { route, options }),
    ])
    const request = reply.request()
    assert.ok(request.headers()['idempotency-key'] === options.headers['Idempotency-Key'])
    assert.ok(request.headers()['if-match'] === options.headers['If-Match'])
    assert.ok(request.postData() === options.body)
    assert.equal(reply.status(), 204)
    assert.equal(await reply.finished(), null)
    assert.equal((await page.reload()).status(), 200)
    assert.equal(page.url(), origin + '/apply/')
    const { signIn, claims } = await sessionIdentity(page)
    assert.equal(signIn, 'registrar')
    assert.ok(claims?.sub === input.reviewer.subject)
    return { status: reply.status() }
  }
  page.on('request', observe)
  try {
    const review = await reviewSeededTask(send, input, decide)
    assert.equal(decisionPosts, 1)
    return { ...review, recoveredAfterReload: true, decisionPosts }
  } finally {
    page.off('request', observe)
  }
}

// Compare the producer's retained result with its original acceptance outside the page.
export function checkReviewResult(accepted, result, decision) {
  assert.equal(result.requestId, accepted.requestId)
  assert.deepEqual(result.subject, accepted.subject)
  assert.equal(result.submissionDigest, accepted.submissionDigest)
  assert.deepEqual(result.policy, accepted.policy)
  assert.match(result.resultId, /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/iu)
  assert.equal(result.status, 'answered')
  assert.equal(result.outcome, decision.outcome)
}

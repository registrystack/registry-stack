import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'

// Playwright's page timeout doesn't cover evaluate() or response.finished().
// Bound each operation on its own so a late result cannot resume the journey.
export async function reviewStep(label, pending) {
  let timer
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new DOMException('Timed out during ' + label + '.', 'TimeoutError')), 15_000)
  })
  try {
    return await Promise.race([pending, deadline])
  } catch (error) {
    // Only static phase names are safe here. Never print the request or error.
    console.error('Reference review stopped during ' + label + '.')
    throw error
  } finally {
    clearTimeout(timer)
  }
}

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
  const claim = await reviewStep('task claim', send(path + '/claim' + staff, {
    method: 'POST', headers: headers(task.revision),
  }))
  assert.equal(claim.status, 200)
  exactTask(claim.body)
  assert.equal(claim.body.queue, task.queue)
  assert.equal(claim.body.revision, task.revision + 1)
  assert.equal(claim.body.heldByCaller, true)
  assert.deepEqual(claim.body.state, { held: { holder: reviewer } })

  const context = await reviewStep('context read', send(path + '/context' + staff))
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
  const own = await reviewStep('own decisions read',
    send('review-tasks/own-decisions?queue=' + encodeURIComponent(task.queue) + '&accessProfile=staff'))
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

  const settled = await reviewStep('retained task read', send('review-tasks/' + encodeURIComponent(item.taskId) + staff))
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

// Drain the empty response so Chromium can finish the request. Keep the page
// result unused. Playwright checks the POST and 204 before reload and recovery.
export async function reviewAfterReload({ page, origin, sessionIdentity }, send, input) {
  let decisionPosts = 0
  const observe = request => {
    const url = new URL(request.url())
    if (url.origin === origin && request.method() === 'POST'
      && /^\/casework\/v1\/review-tasks\/[^/]+\/decisions$/u.test(url.pathname)) decisionPosts++
  }
  const decide = async (path, options) => {
    const route = '/casework/v1/' + path
    const matches = request => request.url() === origin + route && request.method() === 'POST'
    const failed = Promise.withResolvers()
    const onFailure = request => {
      if (matches(request)) failed.reject(new Error('Decision request failed.'))
    }
    // A request can fail after the headers and never signal completion.
    page.on('requestfailed', onFailure)
    let reply
    try {
      const responses = Promise.all([
        page.waitForResponse(r => r.url() === origin + route && matches(r.request())),
        page.evaluate(async ({ route, options }) => {
          const response = await fetch(route, {
            ...options, cache: 'no-store', headers: { 'Registry-Client': 'page', ...options.headers },
          })
          await response.arrayBuffer()
        }, { route, options }),
      ])
      reply = (await reviewStep('decision dispatch', Promise.race([responses, failed.promise])))[0]
      const request = reply.request()
      assert.ok(request.headers()['idempotency-key'] === options.headers['Idempotency-Key'])
      assert.ok(request.headers()['if-match'] === options.headers['If-Match'])
      assert.ok(request.postData() === options.body)
      assert.equal(reply.status(), 204)
      assert.equal(await reviewStep('decision completion', Promise.race([reply.finished(), failed.promise])), null)
    } finally {
      page.off('requestfailed', onFailure)
    }
    assert.equal((await reviewStep('reviewer reload', page.reload())).status(), 200)
    assert.equal(page.url(), origin + '/apply/')
    const { signIn, claims } = await reviewStep('reviewer sign-in read', sessionIdentity(page))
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

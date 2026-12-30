import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'

// Follow the installed starter's authored decision on the single seeded task.
// The browser receives no producer credential. Neither write is retried.
export async function reviewSeededTask(send, { task, submission, decision, reviewer, accepted }) {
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
  const answer = await send(path + '/decisions' + staff, {
    method: 'POST',
    headers: { ...headers(claim.body.revision), 'Content-Type': 'application/json' },
    body: JSON.stringify({ decision }),
  })
  assert.equal(answer.status, 204)

  const settled = await send(path + staff)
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
  assert.deepEqual(item.decisionReceipt, receipt)
  return {
    claim: claim.status, context: context.status, decision: answer.status,
    task: settled.status, ownDecisions: own.status, sameReceipt: true,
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

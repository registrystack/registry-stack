// One reviewer's steps on a review of the reviewed-notice host, through the
// published gateway, for a Browser that has signed in as that reviewer.
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { setTimeout as pause } from 'node:timers/promises'
import { json } from './reference-browser.mjs'

// The open review task of one application, once it reaches the queue.
export async function openTask(reviewer, applicationId) {
  for (const deadline = Date.now() + 30_000; ; await pause(1000)) {
    const listed = await reviewer.app('/casework/v1/review-tasks?queue=applications&accessProfile=staff')
    assert.equal(listed.status, 200, 'The reviewer could not list the queue.')
    const task = json(listed).items.find(item => item.state === 'open' && item.subject.id === applicationId)
    if (task) return task
    assert.ok(Date.now() < deadline, 'No open review task reached the queue.')
  }
}

export async function approve(reviewer, task) {
  const claim = await reviewer.app(`/casework/v1/review-tasks/${task.taskId}/claim?accessProfile=staff`, {
    method: 'POST', headers: { 'If-Match': `"${task.revision}"`, 'Idempotency-Key': randomUUID() },
  })
  assert.ok(claim.status >= 200 && claim.status < 300, 'Claim answered HTTP ' + claim.status)
  const current = await reviewer.app(`/casework/v1/review-tasks/${task.taskId}?accessProfile=staff`)
  assert.equal(current.status, 200)
  const decided = await reviewer.app(`/casework/v1/review-tasks/${task.taskId}/decisions?accessProfile=staff`, {
    method: 'POST', headers: { 'If-Match': `"${json(current).revision}"`, 'Idempotency-Key': randomUUID() },
    body: { decision: { type: 'approve', outcome: 'approved' } },
  })
  assert.equal(decided.status, 204, 'The decision answered HTTP ' + decided.status)
}

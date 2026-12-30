import assert from 'node:assert/strict'
import test from 'node:test'
import { notice } from './notice.ts'

const mailboxes = { permits: { name: 'Permit requests', email: 'permit-officers@permits.example.org' } }
const event = {
  id: '0d9f8b3e-6f57-4a50-9d0a-2c61b1e0a001',
  type: 'task-opened',
  data: { queue: 'permits', taskId: '3f1d3a52-6c1e-4f0e-9a53-0d9a3f0b7c11', dueAt: '2027-01-04T00:00:00Z' },
}

test('an event becomes one message to its queue mailbox', () => {
  assert.deepEqual(notice(event, mailboxes), {
    senderProfile: 'officer-notices',
    to: { email: 'permit-officers@permits.example.org' },
    template: { id: 'task-opened', version: '1' },
    locale: 'en',
    data: { queue: 'Permit requests', task: '3f1d3a52-6c1e-4f0e-9a53-0d9a3f0b7c11', due: '2027-01-04 00:00 UTC' },
  })
})

test('a reminder has its own template, and a task may have no deadline', () => {
  const message = notice({ ...event, type: 'task-reminder', data: { ...event.data, dueAt: null } }, mailboxes)
  assert.equal(message.template.id, 'task-reminder')
  assert.equal(message.data.due, 'no deadline')
})

test('an event this service cannot place is refused, not sent elsewhere', () => {
  for (const unusable of [
    null,
    { ...event, type: 'task-assigned' },
    { ...event, data: { ...event.data, queue: 'appeals' } },
    { ...event, data: { ...event.data, queue: 'constructor' } },
    { ...event, data: { queue: 'permits' } },
  ]) {
    assert.equal(typeof notice(unusable, mailboxes).refused, 'string')
  }
})

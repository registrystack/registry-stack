// Take the reviewer out of the review queue, or put the reviewer back, as the
// administrator of the queue. Then check what the reviewer gets.
//
//   online-backup-staff.mjs remove|return REFERENCE_CONFIG APP_PORT ISSUER_PORT
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { json, referenceHost } from './reference-browser.mjs'

const [mode, config, appPort, issuerPort] = process.argv.slice(2)
assert.ok(mode === 'remove' || mode === 'return', 'Pass remove or return.')
const { Browser } = referenceHost({ config, appPort, issuerPort, composeArgs: ['compose'] })
const password = name => readFileSync(join(config, 'people', name), 'utf8')
const receipt = JSON.parse(readFileSync(join(config, 'thunderid/identity-receipt.json'), 'utf8'))
const person = { issuer: receipt.issuer, subject: receipt.users['reference-reviewer'].sub }
const isPerson = member => member.issuer === person.issuer && member.subject === person.subject

const administrator = new Browser()
await administrator.signIn('/admin/', 'reference-review-admin', password('REVIEW_ADMIN_PASSWORD'))
const directory = await administrator.app('/casework/v1/directory?accessProfile=administrator')
assert.equal(directory.status, 200, 'The administrator could not read the directory.')
const { revision, teams } = json(directory)
const team = teams.find(({ id }) => id === 'reviewers')
assert.equal(team.members.some(isPerson), mode === 'remove', 'The queue has other staff than the test expects.')
const others = team.members.filter(member => !isPerson(member))
const changed = await administrator.app('/casework/v1/directory/teams/reviewers?accessProfile=administrator', {
  method: 'PUT', headers: { 'If-Match': `"${revision}"`, 'Idempotency-Key': randomUUID() },
  body: { staff: mode === 'remove' ? others : [...others, person], supervisors: team.supervisors, servedQueues: team.servedQueues },
})
assert.equal(changed.status, 200, 'The change of the staff answered HTTP ' + changed.status)

const reviewer = new Browser()
await reviewer.signIn('/review/', 'reference-reviewer', password('REVIEWER_PASSWORD'))
const queue = await reviewer.app('/casework/v1/review-tasks?queue=applications&accessProfile=staff')
const refused = queue.status === 403 || queue.status === 404
assert.ok(refused || queue.status === 200, 'The queue answered HTTP ' + queue.status)
const tasks = refused ? 0 : json(queue).items.length
assert.equal(tasks > 0, mode === 'return', 'The reviewer sees ' + tasks + ' tasks of the queue.')

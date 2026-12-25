// People around a rehearsed upgrade, through the published gateway.
//
//   upgrade-people.mjs staff REFERENCE_CONFIG APP_PORT ISSUER_PORT
//     the administrator gives the review queue its reviewer
//   upgrade-people.mjs probes REFERENCE_CONFIG APP_PORT ISSUER_PORT APPLICATION_ID compose ARGS...
//     prints who gets which answer. The list must be the same before and after
//     an upgrade. It also fails by itself if a refusal is missing.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { json, referenceHost } from './reference-browser.mjs'
import { staffQueue } from './reviewed-notice-review.mjs'

const [mode, config, appPort, issuerPort, applicationId, ...composeArgs] = process.argv.slice(2)
const { Browser, inProducts } = referenceHost({ config, appPort, issuerPort, composeArgs: composeArgs.length ? composeArgs : ['compose'] })
const password = name => readFileSync(join(config, 'people', name), 'utf8')

const administrator = new Browser()
await administrator.signIn('/admin/', 'reference-review-admin', password('REVIEW_ADMIN_PASSWORD'))
if (mode === 'staff') {
  await staffQueue(administrator, JSON.parse(readFileSync(join(config, 'thunderid/identity-receipt.json'), 'utf8')))
} else {
  assert.equal(mode, 'probes', 'Pass staff or probes.')
  const anonymous = new Browser()
  const reviewer = new Browser()
  await reviewer.signIn('/review/', 'reference-reviewer', password('REVIEWER_PASSWORD'))
  const record = `/registry/applications/v1/records/applications/${applicationId}?accessProfile=application-reviewer`
  const queue = '/casework/v1/review-tasks?queue=applications&accessProfile=staff'
  const directory = '/casework/v1/directory?accessProfile=administrator'
  const answers = {}
  for (const [who, browser] of Object.entries({ anonymous, reviewer, administrator })) {
    for (const [what, path] of Object.entries({ record, queue, directory })) {
      answers[who + ' ' + what] = (await browser.app(path)).status
    }
  }
  // Each product by itself, without the gateway and without a token.
  const direct = {
    breg: `8100/v1/records/applications/${applicationId}?accessProfile=application-reviewer`,
    casework: '8500/v1/review-tasks?queue=applications&accessProfile=staff',
    coordinator: '8108/v1/runs',
    messaging: '8107/v1/messages/00000000-0000-4000-8000-000000000000',
  }
  Object.assign(answers, JSON.parse(inProducts(`
    const answers = {}
    for (const [product, path] of Object.entries(${JSON.stringify(direct)})) {
      const answer = await fetch('http://127.0.0.1:' + path, { signal: AbortSignal.timeout(5000) })
      answers['no token ' + product] = answer.status
    }
    console.log(JSON.stringify(answers))
  `)))
  const fields = json(await reviewer.app(record)).data?.domainData
  answers['fields for the reviewer'] = Object.keys(fields ?? {}).sort()

  const refused = Object.entries(answers).filter(([name]) => /^(?:anonymous|no token) /u.test(name))
  assert.ok(refused.every(([, status]) => status === 401), 'A caller without a sign-in was not refused: ' + JSON.stringify(refused))
  assert.equal(answers['reviewer record'], 200)
  assert.equal(answers['reviewer queue'], 200)
  assert.equal(answers['administrator directory'], 200)
  assert.equal(answers['reviewer directory'], 403, 'A reviewer acts as administrator.')
  // The administrator has signed in, and has no role for the register.
  assert.ok([401, 403].includes(answers['administrator record']), 'A person without the role reads an application.')
  assert.ok(answers['fields for the reviewer'].includes('applicantName'))
  assert.ok(!answers['fields for the reviewer'].includes('email'), 'BReg shows the address to the reviewer.')
  console.log(JSON.stringify(answers, null, 2))
}

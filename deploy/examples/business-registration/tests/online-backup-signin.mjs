// Keep the sign-in of the reviewer, and check later what the running instance
// answers to it.
//
//   online-backup-signin.mjs save|accepted|refused REFERENCE_CONFIG APP_PORT ISSUER_PORT FILE
import assert from 'node:assert/strict'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { referenceHost } from './reference-browser.mjs'

const [mode, config, appPort, issuerPort, file] = process.argv.slice(2)
const expected = { accepted: 200, refused: 401 }[mode]
assert.ok(mode === 'save' || expected, 'Pass save, accepted or refused.')
const { Browser } = referenceHost({ config, appPort, issuerPort, composeArgs: ['compose'] })
const reviewer = new Browser()
if (mode === 'save') {
  await reviewer.signIn('/review/', 'reference-reviewer', readFileSync(join(config, 'people/REVIEWER_PASSWORD'), 'utf8'))
  writeFileSync(file, JSON.stringify([...reviewer.cookies]), { mode: 0o600 })
} else {
  reviewer.cookies = new Map(JSON.parse(readFileSync(file, 'utf8')))
  const answer = await reviewer.app('/casework/v1/review-tasks?queue=applications&accessProfile=staff')
  assert.equal(answer.status, expected, 'The kept sign-in got HTTP ' + answer.status)
}

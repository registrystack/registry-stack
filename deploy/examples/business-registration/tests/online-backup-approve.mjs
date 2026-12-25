// Sign in as the reviewer and approve the review of one application.
//
//   online-backup-approve.mjs REFERENCE_CONFIG APP_PORT ISSUER_PORT APPLICATION_ID
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { referenceHost } from './reference-browser.mjs'
import { approve, openTask } from './reviewed-notice-review.mjs'

const [config, appPort, issuerPort, applicationId] = process.argv.slice(2)
const { Browser } = referenceHost({ config, appPort, issuerPort, composeArgs: ['compose'] })
const reviewer = new Browser()
await reviewer.signIn('/review/', 'reference-reviewer', readFileSync(join(config, 'people/REVIEWER_PASSWORD'), 'utf8'))
await approve(reviewer, await openTask(reviewer, applicationId))

// SPDX-License-Identifier: Apache-2.0
// manual-test: Gap: no job runs this sign-in journey beside the service previews.

// Run with RSTACK_BREG_BIN, RSTACK_BREGCTL_BIN and RSTACK_SESSION_BIN
// pointing at source builds, Docker and the matching packed TypeScript client.
// node test-rstack-dev-sign-ins.mjs /absolute/rstack /absolute/client.tgz [/absolute/playwright/index.mjs]
import assert from 'node:assert/strict'
import { isAbsolute } from 'node:path'
import { pathToFileURL } from 'node:url'
import { sharedSignInPreview } from './service-preview-shared-sign-in.mjs'

const [rstack, tarball, browserModule, ...extra] = process.argv.slice(2)
assert.ok(
  rstack && tarball && !extra.length && process.argv.slice(2).every(isAbsolute),
  'Usage: node test-rstack-dev-sign-ins.mjs /absolute/rstack /absolute/client.tgz [/absolute/playwright/index.mjs]',
)
let browser
try {
  if (browserModule) {
    const { chromium } = await import(pathToFileURL(browserModule).href)
    browser = await chromium.launch({ executablePath: process.env.PLAYWRIGHT_CHROMIUM })
  }
  console.log(JSON.stringify(await sharedSignInPreview(rstack, tarball, browser)))
} finally {
  await browser?.close()
}

// SPDX-License-Identifier: Apache-2.0
// Loads one signed-in page twice by ordinary navigation, in one browser
// profile, so the second load sees what the first one left in the HTTP cache.
// binary.rs runs this and counts the requests at the page host.
import { pathToFileURL } from 'node:url'

const [playwright, url] = process.argv.slice(2)
if (!playwright || !url) {
  throw new Error('Usage: node second-load.mjs /absolute/playwright-core/index.mjs URL')
}
const { chromium } = await import(pathToFileURL(playwright).href)
const browser = await chromium.launch({ executablePath: process.env.PLAYWRIGHT_CHROMIUM })
try {
  const page = await browser.newPage()
  page.on('console', message => console.error(`console: ${message.text()}`))
  for (const load of ['first', 'second']) {
    // Never reload(): a reload bypasses or revalidates the cache.
    await page.goto(url)
    // The page sets this once its script, style sheet and fetches have run.
    // The first load passes through sign-in before it gets here.
    await page.waitForFunction(() => document.documentElement.dataset.ready === 'yes')
      .catch(error => { throw new Error(`the ${load} load did not finish at ${page.url()}: ${error.message}`) })
    await page.goto('about:blank')
  }
} finally {
  await browser.close()
}

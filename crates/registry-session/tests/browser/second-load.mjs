// SPDX-License-Identifier: Apache-2.0
// Loads one signed-in page by ordinary navigation, in one browser profile, so
// each load sees what the ones before it left in the HTTP cache. Before the
// third, the browser revalidates a hashed asset and hears 304.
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
  for (const load of ['first', 'second', 'third']) {
    // Never reload(): a reload bypasses or revalidates the cache.
    await page.goto(url)
    // The page sets this once its script, style sheet and fetches have run.
    // The first load passes through sign-in before it gets here.
    await page.waitForFunction(() => document.documentElement.dataset.ready === 'yes')
      .catch(error => { throw new Error(`the ${load} load did not finish at ${page.url()}: ${error.message}`) })
    if (load === 'second') {
      await page.evaluate(async () => {
        const answer = await fetch('/apply/assets/app-3f9a.js', { cache: 'no-cache' })
        await answer.text()
      })
    }
    await page.goto('about:blank')
  }
} finally {
  await browser.close()
}

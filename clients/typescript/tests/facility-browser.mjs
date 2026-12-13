// Run with the path to a prepared copy of examples/facility, outside the package.
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import { chromium } from 'playwright-core'
import { createServer } from 'vite'

test('an officer can print the registered address and follow a correction', async (t) => {
  const server = await createServer({
    root: resolve(process.argv[2]),
    server: { host: '127.0.0.1', port: 0 },
  })
  t.after(() => server.close())
  await server.listen()
  const browser = await chromium.launch()
  t.after(() => browser.close())
  const page = await browser.newPage({ viewport: { width: 375, height: 800 } })
  page.setDefaultTimeout(5000)
  const errors = []
  page.on('pageerror', (error) => errors.push(error.message))
  page.on('request', (request) => {
    if (new URL(request.url()).pathname.startsWith('/registry/')) errors.push('Fixture made a network call')
  })
  await page.goto(server.resolvedUrls.local[0])
  const click = (name) => page.getByRole('button', { name, exact: true }).click()
  const visible = (text) => page.getByText(text, { exact: true }).waitFor()
  const id = page.getByLabel('Record ID', { exact: true })
  const example = await id.inputValue()
  assert.match(example, /^[a-f0-9-]{36}$/u)
  await click('Open record')
  await visible('North Clinic')
  await id.fill('00000000-0000-4000-8000-000000000001')
  await click('Open record')
  await visible('No matching record is available to you.')
  assert.equal(await page.getByText('North Clinic').isVisible(), false)
  await id.fill(example)
  await click('Open record')
  await page.getByLabel('Address line').fill('28 River Road')
  await click('Save draft')
  await visible('Draft.')
  assert.equal(await page.getByRole('button', { name: 'Submit for review' }).isVisible(), true)
  await click('Submit for review')
  await visible('Under review.')
  assert.equal(await page.getByRole('button', { name: 'Submit for review' }).isVisible(), false)
  await click('Refresh status')
  await visible('Approved.')
  await visible('Waiting for application.')
  await page.emulateMedia({ media: 'print' })
  const certificate = page.locator('#certificate')
  assert.match(await certificate.textContent(), /14 River Road/u)
  assert.equal(await certificate.isVisible(), true)
  assert.equal(await page.locator('fieldset > :visible').count(), 1)
  await page.emulateMedia({ media: 'screen' })
  await click('Refresh status')
  await visible('Applied.')
  await certificate.getByText('28 River Road', { exact: false }).waitFor()
  assert.doesNotMatch(await certificate.textContent(), /14 River Road/u)
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true)
  await page.evaluate(() => {
    window.print = () => {
      document.title = 'Printed'
    }
  })
  await click('Print certificate')
  assert.equal(await page.title(), 'Printed')
  assert.deepEqual(errors, [])
})

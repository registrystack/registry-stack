import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'

export async function registerBusiness(page, origin, name) {
  const legalName = 'Synthetic business for ' + name
  const registrationNumber = 'LOGOUT-' + randomUUID().slice(0, 8)
  await page.locator('#legal-name').fill(legalName)
  await page.locator('#registration-number').fill(registrationNumber)
  const response = page.waitForResponse(item =>
    item.url() === origin + '/api/functions/register-business' && item.request().method() === 'POST')
  await page.getByRole('button', { name: 'Register business', exact: true }).click()
  const submitted = await response
  assert.equal(submitted.status(), 200)
  // The page has already read the response. DevTools can lose its separate copy of the body.
  // Use the rendered ID and verify the corresponding BReg record in the journey.
  await page.getByRole('heading', { name: 'Business registered' }).waitFor()
  const recordId = await page.locator('#record-id').textContent()
  assert.match(recordId, /^[0-9a-f-]{36}$/i)
  return { recordId, legalName, registrationNumber, registeringOffice: 'central' }
}

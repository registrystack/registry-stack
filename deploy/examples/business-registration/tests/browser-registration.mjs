import assert from 'node:assert/strict'

export async function registerBusiness(page, origin, { legalName, registrationNumber }) {
  await page.locator('#legal-name').fill(legalName)
  await page.locator('#registration-number').fill(registrationNumber)
  const [submitted] = await Promise.all([
    page.waitForResponse(item =>
      item.url() === origin + '/api/functions/register-business' && item.request().method() === 'POST'),
    page.getByRole('button', { name: 'Register business', exact: true }).click(),
  ])
  const status = submitted.status()
  assert.equal(status, 200)
  // The page has already consumed the response and read back the registered Record.
  await page.getByRole('heading', { name: 'Business registered' }).waitFor()
  const recordId = await page.locator('#record-id').textContent()
  assert.match(recordId, /^[0-9a-f-]{36}$/i)
  return { status, recordId }
}

import { createRegistryClient } from '../../generated/service.js'
import { functionPaths } from '../../generated/routes.js'

const { licences } = createRegistryClient()
const profile = { accessProfile: 'licence-holder' } as const
const receiptKey = 'medical-licence-renewal.record'
const newExpiresOn = '2028-06-30'
const formatDate = new Intl.DateTimeFormat('en-GB', { dateStyle: 'long', timeZone: 'UTC' })

type RenewalAttempt = {
  body: {
    licenceId: string
    reviewedExpiresOn: string
    preconditions: Awaited<ReturnType<typeof licences.conditions>>
  }
  data: Awaited<ReturnType<typeof licences.read>>['data']
  expiry: string
  idempotencyKey: string
}

class RenewalFunctionError extends Error {
  readonly outcomeUnknown: boolean

  constructor(outcomeUnknown: boolean) {
    super(outcomeUnknown ? 'The renewal result is uncertain.' : 'The renewal was refused.')
    this.outcomeUnknown = outcomeUnknown
  }
}

function element<T extends HTMLElement>(id: string): T {
  const node = document.getElementById(id)
  if (!node) throw new Error('The page needs #' + id)
  return node as T
}

function date(id: string, value: string) {
  const time = element<HTMLTimeElement>(id)
  time.dateTime = value
  time.textContent = formatDate.format(new Date(value + 'T00:00:00Z'))
}

async function loadRenewal() {
  const { items, nextCursor } = await licences.list('licence', profile)
  const [licence] = items
  if (!licence || items.length !== 1 || nextCursor !== null) throw new Error('The demo needs one licence.')
  const preconditions = await licences.conditions('renew', { licenceId: licence.id }, profile)
  const { data } = await licences.read('licence', licence.id, profile)
  if (!data.expiresOn || !data.licenceNumber || !data.holderName) throw new Error('Licence details are incomplete.')
  return {
    body: { licenceId: licence.id, reviewedExpiresOn: data.expiresOn, preconditions },
    data,
    expiry: data.expiresOn,
    idempotencyKey: crypto.randomUUID(),
  } satisfies RenewalAttempt
}

async function renewLicence(attempt: RenewalAttempt): Promise<string | undefined> {
  let response: Response
  try {
    response = await fetch(functionPaths.renew, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
        'Idempotency-Key': attempt.idempotencyKey,
        'Registry-Client': 'page',
      },
      body: JSON.stringify(attempt.body),
    })
  } catch {
    throw new RenewalFunctionError(true)
  }

  if (response.status >= 500) throw new RenewalFunctionError(true)
  if (!response.ok) throw new RenewalFunctionError(false)

  try {
    const result: unknown = await response.json()
    if (typeof result === 'object' && result !== null &&
        typeof (result as { recordId?: unknown }).recordId === 'string') {
      return (result as { recordId: string }).recordId
    }
  } catch {
    // A successful response confirms the write even when its receipt cannot be read.
  }
  return undefined
}

function checkPage() {
  const summary = element('summary')
  const status = element('status')
  const alert = element('error')
  const button = element<HTMLButtonElement>('renew')
  let attempt: RenewalAttempt | undefined

  function confirm(id: string) {
    status.textContent = 'Your licence was renewed.'
    try {
      sessionStorage.setItem(receiptKey, id)
      location.assign('/confirmation.html')
    } catch {
      status.textContent = 'Your licence was renewed. Reload this page to read its new expiry.'
    }
  }

  async function load() {
    attempt = undefined
    button.disabled = true
    summary.hidden = true
    status.textContent = 'Getting your licence.'
    try {
      const current = await loadRenewal()
      element('holder').textContent = current.data.holderName ?? ''
      element('licence').textContent = current.data.licenceNumber ?? ''
      date('current-expiry', current.expiry)
      date('requested-expiry', newExpiresOn)
      summary.hidden = false
      status.textContent = ''
      if (current.expiry === newExpiresOn) {
        confirm(current.body.licenceId)
      } else if (current.data.status === 'active' && current.expiry < newExpiresOn) {
        attempt = current
        button.disabled = false
      } else {
        alert.textContent = 'This licence is unavailable for the demo renewal. Reload to check again.'
      }
    } catch {
      status.textContent = ''
      alert.textContent = 'We could not load your licence. Reload the page to try again.'
    }
  }

  button.addEventListener('click', async () => {
    if (!attempt || button.disabled) return
    button.disabled = true
    alert.textContent = ''
    status.textContent = 'Renewing your licence.'
    let recordId: string | undefined
    try {
      recordId = await renewLicence(attempt)
    } catch (error) {
      status.textContent = ''
      if (error instanceof RenewalFunctionError && error.outcomeUnknown) {
        alert.textContent = 'We could not tell whether your licence was renewed. Try again to check the same renewal.'
        button.disabled = false
        return
      }
      await load()
      if (attempt) alert.textContent = 'We could not renew your licence. Check the latest details before you try again.'
      return
    }
    if (recordId) confirm(recordId)
    else status.textContent = 'Your licence was renewed. Reload this page to read its new expiry.'
  })
  void load()
}

async function confirmationPage() {
  const status = element('status')
  const heading = element('heading')
  let id: string | null = null
  try {
    id = sessionStorage.getItem(receiptKey)
  } catch {
    // The licence can still be read from the review page.
  }
  if (!id) {
    status.textContent = 'Return to check your answers to see your licence.'
    element('back').hidden = false
    return
  }
  try {
    const { data } = await licences.read('licence', id, profile)
    if (!data.licenceNumber || !data.expiresOn) throw new Error('Licence details are incomplete.')
    heading.textContent = 'Licence renewed'
    document.title = 'Licence renewed | Medical licence renewal'
    element('licence').textContent = data.licenceNumber
    date('renewed-expiry', data.expiresOn)
    element('confirmation').hidden = false
    status.textContent = ''
  } catch {
    status.textContent = 'Your licence was renewed. Reload the page to read its current expiry.'
  }
}

if (document.body.dataset.page === 'check') checkPage()
else void confirmationPage()

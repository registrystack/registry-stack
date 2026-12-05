import { createRegistryClient } from '../../generated/service.js'
import { functions } from '../../generated/routes.js'

const { licences } = createRegistryClient()
const renew = functions.attempt('renew')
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
  } satisfies RenewalAttempt
}

async function renewLicence(attempt: RenewalAttempt, abandonUnresolved: boolean): Promise<string | undefined> {
  const answer = await renew({ body: attempt.body, abandonUnresolved, headers: { Accept: 'application/json' } })
  if (!answer.ok) throw new RenewalFunctionError(answer.outcomeUnknown)
  const result = answer.data
  if (typeof result === 'object' && result !== null &&
      typeof (result as { recordId?: unknown }).recordId === 'string') {
    return (result as { recordId: string }).recordId
  }
  return undefined
}

function checkPage() {
  const summary = element('summary')
  const status = element('status')
  const alert = element('error')
  const button = element<HTMLButtonElement>('renew')
  const sendNew = element<HTMLButtonElement>('send-new')
  let attempt: RenewalAttempt | undefined
  let unresolved = false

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

  function showUnresolved() {
    alert.textContent = 'The earlier attempt may have gone through. Retry unchanged or send a new request.'
    button.textContent = 'Retry unchanged'
    button.disabled = sendNew.disabled = false
    sendNew.hidden = false
  }

  async function submitRenewal(abandonUnresolved = false) {
    if (!attempt || button.disabled) return
    button.disabled = sendNew.disabled = true
    alert.textContent = ''
    status.textContent = 'Renewing your licence.'
    let current = attempt
    if (abandonUnresolved) {
      try {
        current = await loadRenewal()
      } catch {
        status.textContent = ''
        showUnresolved()
        return
      }
      if (current.expiry === newExpiresOn) {
        confirm(current.body.licenceId)
        return
      }
    }
    let recordId: string | undefined
    try {
      recordId = await renewLicence(current, abandonUnresolved)
    } catch (error) {
      status.textContent = ''
      if (abandonUnresolved && error instanceof RenewalFunctionError) unresolved = false
      unresolved ||= !(error instanceof RenewalFunctionError) || error.outcomeUnknown
      if (unresolved) {
        attempt = current
        showUnresolved()
        return
      }
      button.textContent = 'Renew licence'
      sendNew.hidden = true
      await load()
      if (attempt) alert.textContent = 'We could not renew your licence. Check the latest details before you try again.'
      return
    }
    unresolved = false
    sendNew.hidden = true
    if (recordId) confirm(recordId)
    else status.textContent = 'Your licence was renewed. Reload this page to read its new expiry.'
  }
  button.addEventListener('click', () => { void submitRenewal() })
  sendNew.addEventListener('click', () => { void submitRenewal(true) })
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

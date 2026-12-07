import { createRegistryClient } from '../../generated/service.js'
import { functions } from '../../generated/routes.js'

const { businesses } = createRegistryClient()
const registerBusiness = functions.attempt('register-business')
const profile = { accessProfile: 'business-registrar' } as const

function element<T extends HTMLElement>(id: string): T {
  const node = document.getElementById(id)
  if (!node) throw new Error('The page needs #' + id)
  return node as T
}

function text(value: FormDataEntryValue | null, maximumLength: number) {
  if (typeof value !== 'string') return undefined
  const bounded = value.trim()
  return bounded.length > 0 && bounded.length <= maximumLength ? bounded : undefined
}

const form = element<HTMLFormElement>('registration')
const submit = element<HTMLButtonElement>('submit')
const status = element('status')
const alert = element('error')
const retryChoices = element('retry-choices')
const retryUnchanged = element<HTMLButtonElement>('retry-unchanged')
const sendNew = element<HTMLButtonElement>('send-new')
type Registration = { legalName: string; registrationNumber: string }
let unresolved: Registration | undefined

function enteredRegistration(): Registration | undefined {
  alert.textContent = ''
  const data = new FormData(form)
  const legalName = text(data.get('legalName'), 160)
  const registrationNumber = text(data.get('registrationNumber'), 32)
  if (!legalName || !registrationNumber) {
    alert.textContent = 'Enter a business name and registration number within the stated limits.'
    return undefined
  }
  return { legalName, registrationNumber }
}

async function register(body: Registration, abandonUnresolved = false) {
  if (submit.disabled) return
  alert.textContent = ''
  submit.disabled = retryUnchanged.disabled = sendNew.disabled = true
  status.textContent = 'Registering the business.'
  try {
    const answer = await registerBusiness({
      body, abandonUnresolved, headers: { Accept: 'application/json' },
    })
    if (answer.outcomeUnknown) unresolved = body
    else if (answer.ok || abandonUnresolved) unresolved = undefined
    if (!answer.ok) throw new Error('The registration could not be confirmed.')
    const result = answer.data
    const recordId = typeof result === 'object' && result !== null
      ? (result as { recordId?: unknown }).recordId
      : undefined
    if (typeof recordId !== 'string') throw new Error('The registration returned no Record.')

    const { data: registered } = await businesses.read('business', recordId, profile)
    if (!registered.legalName || !registered.registrationNumber || registered.status !== 'registered') {
      throw new Error('The registered business Record is incomplete.')
    }
    element('registered-name').textContent = registered.legalName
    element('registered-number').textContent = registered.registrationNumber
    element('record-id').textContent = recordId
    element('confirmation').hidden = false
    form.hidden = true
    status.textContent = ''
  } catch {
    alert.textContent = unresolved
      ? 'The earlier attempt may have gone through. Retry unchanged or send a new request.'
      : 'We could not confirm the business registration. Check the register before trying again.'
    status.textContent = ''
  } finally {
    retryChoices.hidden = unresolved === undefined
    submit.disabled = retryUnchanged.disabled = sendNew.disabled = false
  }
}

form.addEventListener('submit', event => {
  event.preventDefault()
  const body = enteredRegistration()
  if (body) void register(body)
})
retryUnchanged.addEventListener('click', () => {
  if (unresolved) void register(unresolved)
})
sendNew.addEventListener('click', () => {
  const body = enteredRegistration()
  if (body) void register(body, true)
})

// The mount and preview query select the view. Session and the registry
// authorize the function and Record Get independently.
if (location.pathname === '/claim/' ||
    location.pathname === '/' && new URLSearchParams(location.search).get('view') === 'claim') {
  document.title = 'Claim a business'
  element('registrar-view').hidden = true
  const view = element<HTMLTemplateElement>('claimant-view')
  view.replaceWith(view.content)
  setupClaim()
}

function setupClaim() {
  const claimBusiness = functions.attempt('claim-business')
  const claimForm = element<HTMLFormElement>('claim')
  const registration = element<HTMLInputElement>('claim-registration-number')
  const code = element<HTMLInputElement>('claim-proof')
  const claimSubmit = element<HTMLButtonElement>('claim-submit')
  const retry = element<HTMLButtonElement>('claim-retry')
  const correctCode = element<HTMLButtonElement>('claim-correct-code')
  const error = element('claim-error')
  const progress = element('claim-status')
  type Claim = { registrationNumber: string; proof: string }
  let unresolved: Claim | undefined
  let replaceUnresolved = false

  const unknownOutcome = 'The earlier claim may have gone through. Retry the same attempt.'

  function updateClaimControls() {
    const needsRetry = unresolved !== undefined
    claimSubmit.hidden = needsRetry
    retry.hidden = correctCode.hidden = !needsRetry
    registration.readOnly = code.readOnly = needsRetry
  }

  async function showClaimedBusiness(result: unknown) {
    progress.textContent = 'Loading the claimed business.'
    try {
      if (typeof result !== 'object' || result === null || !('recordId' in result) ||
          typeof result.recordId !== 'string') throw new Error('Missing Record ID.')
      const { data: record } = await businesses.read('business', result.recordId, {
        accessProfile: 'business-claimant',
      })
      if (!record.legalName || !record.registrationNumber || !record.registeringOffice || !record.status) {
        throw new Error('Incomplete business Record.')
      }
      element('claimed-name').textContent = record.legalName
      element('claimed-number').textContent = record.registrationNumber
      element('claimed-office').textContent = record.registeringOffice
      element('claimed-status').textContent = record.status
      element('claim-confirmation').hidden = false
    } catch {
      error.textContent = 'The business was claimed, but we could not load its details.'
    } finally {
      progress.textContent = ''
    }
  }

  async function claim(body: Claim, abandonUnresolved = false) {
    replaceUnresolved = false
    claimSubmit.disabled = retry.disabled = correctCode.disabled = true
    registration.readOnly = code.readOnly = true
    code.value = ''
    error.textContent = ''
    progress.textContent = 'Claiming the business.'
    try {
      const answer = await claimBusiness({ body, abandonUnresolved, headers: { Accept: 'application/json' } })
      if (answer.ok) {
        unresolved = undefined
        claimForm.hidden = true
        void showClaimedBusiness(answer.data)
      } else if (answer.outcomeUnknown || unresolved) {
        unresolved = body
        error.textContent = unknownOutcome
      } else {
        error.textContent = answer.status === 422
          ? 'The business could not be claimed.'
          : 'We could not confirm the claim. Try again.'
      }
    } catch {
      unresolved = body
      error.textContent = unknownOutcome
    } finally {
      if (!claimForm.hidden) progress.textContent = ''
      updateClaimControls()
      claimSubmit.disabled = retry.disabled = correctCode.disabled = false
    }
  }

  claimForm.addEventListener('submit', event => {
    event.preventDefault()
    if (claimSubmit.disabled || claimForm.hidden || unresolved) return
    const registrationNumber = text(registration.value, 32)
    const proof = code.value.trim().toUpperCase()
    if (!registrationNumber || !/^[A-Z2-7]{10}$/u.test(proof)) {
      error.textContent = 'Enter a registration number and the 10-character claim code.'
      return
    }
    void claim({ registrationNumber, proof }, replaceUnresolved)
  })
  retry.addEventListener('click', () => {
    if (!retry.disabled && unresolved) void claim(unresolved)
  })
  correctCode.addEventListener('click', () => {
    if (correctCode.disabled || !unresolved) return
    unresolved = undefined
    replaceUnresolved = true
    error.textContent = ''
    progress.textContent = 'Check with the registry steward that the earlier claim is still open and confirm the correct code.'
    updateClaimControls()
    code.focus()
  })
}

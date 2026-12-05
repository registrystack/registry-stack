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

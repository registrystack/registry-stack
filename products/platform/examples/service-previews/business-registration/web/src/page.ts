import { RegistryError } from '@registrystack/client/core'
import { createRegistryClient } from '../../generated/service.js'
import { functions } from '../../generated/routes.js'

const { businesses } = createRegistryClient()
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
// The key of a registration whose outcome is unknown, so submitting it again cannot register twice.
let unsettledKey: string | undefined

form.addEventListener('submit', async (event) => {
  event.preventDefault()
  alert.textContent = ''
  const data = new FormData(form)
  const legalName = text(data.get('legalName'), 160)
  const registrationNumber = text(data.get('registrationNumber'), 32)
  if (!legalName || !registrationNumber) {
    alert.textContent = 'Enter a business name and registration number within the stated limits.'
    return
  }

  submit.disabled = true
  status.textContent = 'Registering the business.'
  try {
    let result: unknown
    try {
      const answer = await functions.invoke('register-business', {
        body: { legalName, registrationNumber }, idempotencyKey: unsettledKey, headers: { Accept: 'application/json' },
      })
      result = answer.data
      unsettledKey = undefined
    } catch (error) {
      unsettledKey = error instanceof RegistryError && error.outcomeUnknown ? error.idempotencyKey : undefined
      throw error
    }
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
    alert.textContent = 'We could not confirm the business registration. Check the register before trying again.'
    status.textContent = ''
    submit.disabled = false
  }
})

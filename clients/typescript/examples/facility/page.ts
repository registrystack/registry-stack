import { describeError, RegistryError, sentence } from '@registrystack/client/core'
import { createRegistryClient, type FacilityProposal } from './service.js'
import { actionInputs } from './service.facility.js'
import { exampleId, fixture } from './fixture.js'

const { facility } = createRegistryClient({ baseUrl: '/registry', fetch: fixture })
const { proposals } = facility
const element = (id: string) => document.getElementById(id) as HTMLElement
const input = (id: string) => document.getElementById(id) as HTMLInputElement
const controls = document.querySelector('fieldset') as HTMLFieldSetElement
input('recordId').value = exampleId
element('action').textContent = actionInputs['correct-address'].display.label

// Keep one record and one request on screen. The officer cannot change targets during a call.
async function run(operation: () => Promise<void>) {
  controls.disabled = true
  element('error').textContent = ''
  try {
    await operation()
  } catch (error) {
    element('error').textContent = describeError(error)
  } finally {
    controls.disabled = false
  }
}

async function openRecord(id: string) {
  element('certificate').hidden = element('print').hidden = element('correction').hidden = true
  const record = await facility.read('facility', id, { accessProfile: 'facility-reader' })
  const { name, facilityCode, addressLine, city, postalCode, status } = record.data
  if (!name || !facilityCode || !addressLine || !city || !postalCode || status !== 'active') {
    element('error').textContent = 'A certificate is unavailable for this record.'
    return
  }
  element('name').textContent = name
  element('address').textContent = [addressLine, city, postalCode].join(', ')
  element('reference').textContent = `Facility ${facilityCode} · Revision ${record.revision}`
  element('certificate').hidden = element('print').hidden = false
  element('print').onclick = () => window.print()

  if (!element('request').hidden) return
  input('line').value = addressLine
  input('city').value = city
  input('postal').value = postalCode
  element('correction').hidden = false
  element('correction').onsubmit = (event) => {
    event.preventDefault()
    void run(async () => {
      const draft = await proposals.start('correct-address', {
        facilityId: record.id,
        addressLine: input('line').value.trim(),
        city: input('city').value.trim(),
        postalCode: input('postal').value.trim(),
      })
      await showRequest(record.id, draft)
    })
  }
}

async function showRequest(id: string, request: FacilityProposal) {
  element('correction').hidden = true
  element('request').hidden = false
  const values = request.input
  element('proposed').textContent = [values?.addressLine, values?.city, values?.postalCode]
    .filter((value) => typeof value === 'string')
    .join(', ')
  element('status').textContent = sentence(`proposal.status.${request.status}`)
  const application = request.applicationStatus
  element('application').textContent =
    application?.state === 'pending'
      ? 'Waiting for application.'
      : application?.state === 'blocked'
        ? 'Application blocked.'
        : application?.state === 'applying'
          ? 'Applying the correction.'
          : (request.decision?.publicReason ?? '')
  element('submit').hidden = !request.can.submit.available
  element('submit').onclick = () => run(async () => showRequest(id, await proposals.submit(request)))
  element('refresh').onclick = () => run(async () => showRequest(id, await proposals.get(request.id)))

  // Approval alone changes no record. Even after application, print only a fresh authorized read.
  if (request.state === 'applied') await openRecord(id)
}

element('lookup').onsubmit = (event) => {
  event.preventDefault()
  element('request').hidden = true
  void run(async () => {
    try {
      await openRecord(input('recordId').value.trim())
    } catch (error) {
      if (!(error instanceof RegistryError && error.status === 404)) throw error
      element('error').textContent = 'No matching record is available to you.'
    }
  })
}

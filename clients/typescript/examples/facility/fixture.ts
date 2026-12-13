// Scripted replies only. No calls leave the browser and no review takes place.
import draft from './fixtures/proposal-draft-optional.json'
import submitted from './fixtures/proposal-submitted.json'
import approved from './fixtures/proposal-approved.json'
import applied from './fixtures/proposal-applied.json'

export const exampleId = applied.application.resultLinks[0].recordId
const proposal = `/registry/v1/proposals/${draft.id}`
const record = `/registry/v1/records/facilities/${exampleId}`
const original = { addressLine: '14 River Road', city: 'Springfield', postalCode: '12001' }
let address = original
let answers = { ...original, facilityId: exampleId }
let review: ArrayIterator<typeof submitted | typeof approved | typeof applied> | undefined
let revision = 1

export const fixture: typeof fetch = async (url, init) => {
  const { pathname, searchParams } = new URL(String(url))
  const profile = searchParams.get('accessProfile')
  const headers = new Headers(init?.headers)
  if (
    headers.get('Registry-Client') !== 'page' ||
    headers.has('Authorization') ||
    init?.credentials !== 'same-origin'
  ) {
    throw new Error('Expected a page request')
  }

  if (init?.method === 'GET' && profile === 'facility-reader') {
    if (pathname !== record) {
      return Response.json(
        {
          type: 'https://id.registrystack.org/problems/registry-breg/resource/not-found',
          status: 404,
          title: 'Not Found',
          code: 'resource.not-found',
          detail: 'The requested resource was not found.',
          traceId: '1'.repeat(32),
        },
        { status: 404, headers: { 'Content-Type': 'application/problem+json' } },
      )
    }
    return Response.json({
      meta: { registryId: 'facility-registry', datasetId: 'facility-registry', recordTypeId: 'facility' },
      data: {
        recordId: exampleId,
        revisionId: String(revision),
        domainData: {
          name: 'North Clinic',
          facilityCode: 'NC-12',
          status: 'active',
          addressLine: address.addressLine,
          city: address.city,
          postalCode: address.postalCode,
        },
      },
    })
  }

  if (profile !== 'facility-correction-author') throw new Error('Expected the author profile')
  if (init?.method === 'POST' && headers.has('Idempotency-Key')) {
    if (pathname === '/registry/v1/actions/correct-address/proposals') {
      answers = JSON.parse(String(init.body)).input
      if (answers.facilityId !== exampleId) throw new Error('Wrong target')
      review = undefined
      return Response.json({ ...draft, input: answers, attachments: {} }, { status: 201 })
    }
    if (pathname === `${proposal}/submit` && headers.get('If-Match') === draft.links.submit.ifMatch) {
      review = [submitted, approved, applied].values()
      return Response.json({ ...submitted, input: answers, attachments: {} })
    }
  }
  if (init?.method === 'GET' && pathname === proposal) {
    const reply = review ? (review.next().value ?? applied) : draft
    if (reply === applied && address !== answers) {
      address = answers
      revision++
    }
    return Response.json({ ...reply, input: answers, attachments: {} })
  }
  throw new Error('Unexpected fixture request')
}

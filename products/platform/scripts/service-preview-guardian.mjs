import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { copyFile, mkdir, readFile, writeFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'

import { stagePreviewClient } from './prepare-service-preview-locks.mjs'

const guardian = new URL('../../breg/examples/guardian-for-child/', import.meta.url)
const starter = new URL('../../documents/examples/development-starter/', import.meta.url)
const preview = new URL('../examples/service-previews/business-registration/', import.meta.url)

const readDocument = `import { defineFunction } from '../../generated/server.js'
import { RegistryError } from '@registrystack/client/core'

export default defineFunction('read-document', async (request, ctx) => {
  if (ctx.caller.kind !== 'person') return new Response(null, { status: 403 })
  const documentId = new URL(request.url).searchParams.get('documentId') ?? ''
  try {
    const { data } = await ctx.asCaller.documents.call('readDocument', { path: { documentId } })
    return Response.json({ id: data.id, party: data.party })
  } catch (error) {
    if (error instanceof RegistryError && error.status === 404 && error.code === 'resource.not-found') {
      return Response.json({ code: error.code }, { status: error.status })
    }
    throw error
  }
})
`

const startProcedure = `import { defineFunction } from '../../generated/server.js'
import { RegistryError } from '@registrystack/client/core'

const workflow = 'guardian-procedure'
const keyPattern = /^[\\x21-\\x7e]{1,255}$/u
const revisionPattern = /^sha256:[0-9a-f]{64}$/u

function isCallContextRequired(error: unknown): error is RegistryError {
  return error instanceof RegistryError
    && error.kind === 'refused'
    && error.reason === 'status'
    && !error.outcomeUnknown
    && !error.raisedByClient
    && error.status === 400
    && error.code === 'call-context.required'
}

export default defineFunction('start-procedure', async (request, ctx) => {
  if (ctx.caller.kind !== 'person' && ctx.caller.kind !== 'service') return new Response(null, { status: 403 })
  if (request.method !== 'POST') return new Response(null, { status: 405, headers: { Allow: 'POST' } })
  const requestKey = request.headers.get('idempotency-key')
  if (!requestKey || !keyPattern.test(requestKey)) return new Response(null, { status: 400 })
  const body = await request.json().catch(() => null)
  const plain = body !== null && typeof body === 'object' && !Array.isArray(body)
  const keys = plain ? Object.keys(body) : []
  const personId = plain && typeof body.personId === 'string' && body.personId ? body.personId : ''
  const sendAfter = plain && typeof body.sendAfter === 'string' && body.sendAfter ? body.sendAfter : ''
  if (!personId || !sendAfter || keys.length !== 2) return new Response(null, { status: 400 })

  const { data: contract } = await ctx.asService.coordinator.call('workflowContract', {
    path: { workflowId: workflow },
  })
  if (contract?.workflow !== workflow
      || typeof contract.workflowRevision !== 'string'
      || !revisionPattern.test(contract.workflowRevision)) {
    throw new Error('Coordinator returned an unexpected workflow contract.')
  }

  const started = await ctx.asService.coordinator.call('startRun', {
    idempotencyKey: ctx.idempotencyKey('start-procedure'),
    body: {
      workflow,
      workflowRevision: contract.workflowRevision,
      input: { personId, sendAfter },
    },
  }).then(
    answer => answer.data,
    (error: unknown) => {
      if (isCallContextRequired(error)) return null
      throw error
    },
  )
  if (started === null) return Response.json({ code: 'call-context.required' }, { status: 400 })
  if (typeof started?.runId !== 'string' || !started.runId
      || started.workflow !== workflow
      || started.workflowRevision !== contract.workflowRevision) {
    throw new Error('Coordinator returned an unexpected started run.')
  }

  const { data: status } = await ctx.asService.coordinator.call('runStatus', {
    path: { runId: started.runId },
  })
  if (status?.runId !== started.runId
      || status.workflow !== workflow
      || status.workflowRevision !== contract.workflowRevision
      || typeof status.state !== 'string' || !status.state) {
    throw new Error('Coordinator returned an unexpected run status.')
  }

  return Response.json({
    runId: status.runId,
    workflow: status.workflow,
    workflowRevision: status.workflowRevision,
    state: status.state,
  })
})
`

const procedureWorkflow = `# yaml-language-server: $schema=https://id.registrystack.org/schemas/coordinator/project/project.v1.schema.json
apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project:
  id: guardian-procedure
  version: '1'
contracts:
  civil-register:
    type: breg
    source: generated/action-contracts.json
operations:
  read-person:
    uses: breg.read-record/v1
    connection: civil-register
  propose-enrolment:
    uses: breg.submit-proposal/v1
    connection: civil-register
    action:
      contract: civil-register
      id: propose-enrolment
workflow:
  actingFor:
    type: context
  input:
    type: object
    additionalProperties: false
    required: [personId, sendAfter]
    properties:
      personId:
        type: string
        format: uuid
      sendAfter:
        type: string
        format: date-time
  deadlineSeconds: 2592000
  start: wait-for-send
  steps:
    wait-for-send:
      type: wait-until
      waitUntil:
        type: input
        path: /sendAfter
      next: read-person
    read-person:
      type: call
      operation: read-person
      as: party
      input:
        type: fields
        fields:
          collection:
            type: literal
            value: persons
          recordId:
            type: input
            path: /personId
      next: submit-enrolment
      onDeclaredRefusal: read-refused
    submit-enrolment:
      type: call
      operation: propose-enrolment
      as: party
      input:
        type: fields
        fields:
          input:
            type: fields
            fields:
              personId:
                type: input
                path: /personId
              schoolName:
                type: literal
                value: River Primary
      next: await-proposal
      onDeclaredRefusal: submit-refused
    await-proposal:
      type: wait-for
      completion:
        step: submit-enrolment
        name: proposal
      timeoutSeconds: 86400
      next: proposal-outcome
      onTimeout: proposal-timed-out
    proposal-outcome:
      type: choose
      choose:
        type: step
        step: await-proposal
        path: /outcome
      cases:
        applied: applied
        rejected: rejected
        cancelled: cancelled
        returned: returned
    read-refused:
      type: finish
      outcome: mandate-not-held
      output:
        type: step
        step: read-person
    submit-refused:
      type: finish
      outcome: mandate-not-held
      output:
        type: step
        step: submit-enrolment
    applied:
      type: finish
      outcome: applied
    rejected:
      type: finish
      outcome: rejected
    cancelled:
      type: finish
      outcome: cancelled
    returned:
      type: finish
      outcome: returned
    proposal-timed-out:
      type: finish
      outcome: proposal-timed-out
  outcomes:
    mandate-not-held:
      type: object
      additionalProperties: false
      required: [refusalCode]
      properties:
        refusalCode:
          type: string
          const: mandate-not-held
    applied:
      type: 'null'
    rejected:
      type: 'null'
    cancelled:
      type: 'null'
    returned:
      type: 'null'
    proposal-timed-out:
      type: 'null'
`

const procedureRuntime = `# yaml-language-server: $schema=https://id.registrystack.org/schemas/coordinator/runtime/runtime.v1.schema.json
apiVersion: id.registrystack.org/formats/coordinator/runtime/v1
kind: CoordinatorRuntimeConfig
secretProviders:
  environment: {}
  file:
    root: /run/registry-coordinator/secrets
database:
  runtimeUrlRef: secret:env/COORDINATOR_DATABASE_URL
  migrationUrlRef: secret:env/COORDINATOR_MIGRATION_URL
namespace: coordinator_guardian_procedure
connections:
  civil-register:
    type: breg
    baseUrl: https://civil-register.example.org
    profile: guardian-coordinator
    authorization:
      tokenEndpoint: https://identity.guardian-for-child.example.test/oauth/token
      clientAssertionAudience: https://identity.guardian-for-child.example.test
      clientId: guardian-coordinator
      signingKeyRef: secret:file/civil-register-client-key
      resource: urn:test:register
      scopes: [registry:guardianship:procedure]
deployment:
  databaseId: guardian-procedure
  runtimeRole: coordinator_runtime
  operatorProfiles: []
  recoveryProfiles: []
  workflows:
    guardian-procedure:
      package:
        root: /opt/registry-coordinator/package
        expectedDigest: sha256:0000000000000000000000000000000000000000000000000000000000000000
      startingProfiles: [procedure-starter]
      operatorProfiles: [procedure-operator]
      recoveryProfiles: [procedure-operator]
  listener:
    bind: 127.0.0.1:8108
    tlsTermination: operator-controlled-upstream
  authentication:
    issuers:
      main:
        issuer: https://identity.guardian-for-child.example.test
        audience: urn:test:guardian-procedure
        allowedClients: from-access-profiles
    accessProfiles:
      procedure-starter:
        actsAs: requester
        requesterClients: [guardian-for-child-functions-procedure-starter]
        subjects: [guardian-for-child-functions-procedure-starter]
        requiredScopes: [coordinator:guardianship:start]
      procedure-operator:
        actsAs: operator
        requesterClients: [procedure-operator]
        subjects: [synthetic-operator]
        requiredScopes: [coordinator:guardianship:operate]
  auditFile: /var/lib/registry-coordinator/audit.jsonl
  auditKeyRef: secret:file/audit-key
  activeStateKey: 1
  stateKeys:
    "1":
      keyRef: secret:file/state-key-1
  admissionKeyRef: secret:file/admission-key
`

function replace(source, anchor, content) {
  const result = source.replace(anchor, content)
  assert.notEqual(result, source, `Guardian preview fixture no longer matches ${anchor}`)
  return result
}

export async function stageGuardianPreview(project, archive) {
  const register = await readFile(new URL('registry.yaml', guardian), 'utf8')
  const documents = await readFile(new URL('documents.yaml', starter), 'utf8')
  const service = await readFile(new URL('service.yaml', starter), 'utf8')
  const dev = await readFile(new URL('dev.yaml', starter), 'utf8')
  // A browser preview takes its products from service.yaml. Session selects
  // the register by audience, while the document policy names its local ID.
  const plan = replace(dev, /\nissuer: .*\nproducts:\n  documents:\n    path: \.\naudiences:\n/u, `
issuer: run
audiences:
  civil-register: urn:test:register
  guardian-procedure: urn:test:guardian-procedure
`)
  const stagedRegister = replace(
    replace(register, '      profiles:\n        - guardian\n', `      profiles:
        - guardian
        - guardian-coordinator
`),
    '\naccessProfiles:\n',
    `
  propose-enrolment:
    label: Propose enrolment
    description: Draft and submit an enrolment proposal for a child under an active guardianship.
    execution:
      mode: proposal
      proposal:
        review:
          type: none
        application:
          mode: manual
        retention:
          mode: operator-erase
    inputs:
      - id: person
        apiName: personId
        type: reference
        target: person
        required: true
        classification: internal
      - id: school-name
        apiName: schoolName
        type: string
        required: true
        minimumLength: 1
        maximumLength: 160
        classification: internal
    plan:
      type: fixed
      effects:
        - id: enrolment
          target:
            recordType: enrolment
          operation: create
          set:
            person:
              fromInput: person
            school-name:
              fromInput: school-name
            status:
              value: submitted

accessProfiles:
  checker:
    actorKind: service
    principalClaim: sub
    requesterClients: [check-client]
    requiredScopes: [mandates:verify]
    permissions:
      mandateChecks: [guardianship]
  guardian-coordinator:
    label: Guardian Coordinator
    actorKind: service
    principalClaim: sub
    requesterClients: [guardian-coordinator]
    requiredScopes: [registry:guardianship:procedure]
    permissions:
      records:
        - recordType: person
          actingFor:
            sourceLabel: guardian-procedure
          rowBoundaries:
            - field: id
              membership: guardianship
          operations: [get]
      actions:
        - action: propose-enrolment
          actingFor:
            sourceLabel: guardian-procedure
          operations: [start]
          targets:
            - recordType: person
              rowBoundaries:
                - field: id
                  membership: guardianship
            - recordType: enrolment
              rowBoundaries:
                - field: person
                  membership: guardianship
      proposals:
        - action: propose-enrolment
          actingFor:
            sourceLabel: guardian-procedure
          operations: [get, submit]
          party: owner
          targets:
            - recordType: person
              rowBoundaries:
                - field: id
                  membership: guardianship
            - recordType: enrolment
              rowBoundaries:
                - field: person
                  membership: guardianship
`,
  )
  const files = {
    'registry/registry.yaml': stagedRegister,
    'documents/documents.yaml': replace(documents, '  citizen-delivery:\n', `  citizen-delivery:
    representation:
      register: civil-register
      mandateSources: [guardianship]
      representativeProfiles: [citizen]
`),
    'manifest.yaml': `public_services:
  - id: guardian-for-child
    title: Read a child's document
`,
    'service.yaml': replace(service, '\nroles:\n', `
service:
  manifest: manifest.yaml
  publicService: guardian-for-child
products:
  breg:
    projects:
      civil-register:
        path: registry
  documents:
    path: documents
  coordinator:
    projects:
      guardian-procedure:
        path: coordinator
ui:
  project: web
  output: dist
functions:
  read-document:
    asCaller: [documents]
    callers:
      page:
        roles: [guardian]
  start-procedure:
    asService:
      role: procedure-starter
      products: [coordinator]
    callers:
      page:
        roles: [guardian]
      machine:
        roles: [procedure-starter]
roles:
  registrar:
    actorKind: human
    accessProfiles:
      breg: [registrar]
  guardian:
    actorKind: human
    accessProfiles:
      breg: [guardian]
  checker:
    actorKind: service
    accessProfiles:
      breg: [checker]
  procedure-starter:
    actorKind: service
    accessProfiles:
      coordinator: [procedure-starter]
  procedure-operator:
    actorKind: human
    accessProfiles:
      coordinator: [procedure-operator]
  guardian-coordinator:
    actorKind: service
    accessProfiles:
      breg: [guardian-coordinator]
`),
    'dev.yaml': replace(plan, '\npeople:\n', `
people:
  registrar:
    subject: synthetic-registrar
    client: registry-portal
    roles: [registrar]
  guardian:
    subject: synthetic-guardian
    client: citizen-portal
    roles: [guardian, citizen]
  checker:
    subject: service
    client: check-client
    roles: [checker]
  procedure-operator:
    subject: synthetic-operator
    client: procedure-operator
    roles: [procedure-operator]
  guardian-coordinator:
    subject: guardian-coordinator
    client: guardian-coordinator
    roles: [guardian-coordinator]
`).trimEnd() + `
bindings:
  coordinatorBregClient:
    connection: civil-register
    identity: guardian-coordinator
preview:
  page: /
  actors:
    guardian:
      breg:
        get: [/v1/acting-for/parties]
`,
    'web/public/index.html': '<!doctype html><html lang="en"><title>Guardian documents</title><h1>Guardian documents</h1></html>',
    'web/src/page.ts': 'export {}\n',
    'coordinator/runtime.yaml': procedureRuntime,
    'coordinator/workflow.yaml': procedureWorkflow,
    'functions/read-document/index.ts': readDocument,
    'functions/start-procedure/index.ts': startProcedure,
  }
  for (const [name, content] of Object.entries(files)) {
    const path = join(project, name)
    await mkdir(dirname(path), { recursive: true })
    await writeFile(path, content)
  }
  await mkdir(join(project, 'registry/tests'), { recursive: true })
  await copyFile(new URL('tests/journeys.yaml', guardian), join(project, 'registry/tests/journeys.yaml'))
  await copyFile(new URL('dev-journeys.yaml', starter), join(project, 'dev-journeys.yaml'))
  for (const name of ['package.json', 'package-lock.json']) {
    await copyFile(new URL(name, preview), join(project, name))
  }
  await stagePreviewClient(project, archive, { pin: true })
}

// Only the step name can reach the hosted probe report. Child errors, browser
// exceptions and assertion diffs can contain credentials or run-private paths.
export async function guardianStep(name, action) {
  try {
    return await action()
  } catch {
    throw new Error(`Guardian preview failed during ${name}.`)
  }
}

async function productAuth(dev, run, loopback, alias, product) {
  const origin = loopback(run.products[product])
  const token = await dev('token', run.run_id, '--as', alias)
  const credential = token.credentials.find(entry => entry.product === product)
  const header = await readFile(credential.header_file, 'utf8')
  const authorization = /^Authorization: (Bearer \S+)\n$/u.exec(header)?.[1]
  assert.ok(authorization)
  return { origin, authorization }
}

async function productWriter(dev, run, loopback, alias, product) {
  const { origin, authorization } = await productAuth(dev, run, loopback, alias, product)
  return async (path, body, etag) => {
    const response = await fetch(new URL(path, origin), {
      method: etag ? 'PATCH' : 'POST',
      headers: {
        Authorization: authorization,
        'Idempotency-Key': randomUUID(),
        'Content-Type': etag ? 'application/json-patch+json' : 'application/json',
        ...(etag && { 'If-Match': etag }),
      },
      body: JSON.stringify(body),
      redirect: 'error',
      signal: AbortSignal.timeout(8_000),
    })
    assert.equal(response.status, etag ? 200 : 201)
    return response
  }
}

const procedureWorkflowName = 'guardian-procedure'
const revisionPattern = /^sha256:[0-9a-f]{64}$/u
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u
const rfc3339UtcPattern = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]00:00)$/u
const problemJsonPattern = /^application\/problem\+json(?:\s*;|$)/iu
const checkNotWaitingProblemType = 'https://id.registrystack.org/problems/registry-coordinator/check/not-waiting'
const timedRefusalSteps = Object.freeze(['read-person', 'read-refused', 'wait-for-send'])
const timedRefusalStepSet = new Set(timedRefusalSteps)
const proposalRunningSteps = Object.freeze(['await-proposal', 'read-person', 'submit-enrolment', 'wait-for-send'])
const proposalDeliveredSteps = Object.freeze(['wait-for-send', 'read-person', 'submit-enrolment'])
const proposalStepOrder = Object.freeze([...proposalDeliveredSteps, 'await-proposal'])
const submitProposalOperation = Object.freeze({
  id: 'breg.submit-proposal/v1',
  version: 1,
  product: 'breg',
  effect: 'mutation',
  keyRequirement: 'required',
  requiresPreparation: true,
  recovery: 'same-command',
  readReceipt: false,
})
const inspectPollIntervalMs = 250
const inspectPollTimeoutMs = 25_000
const proposalResumePollIntervalMs = 1_000
const proposalResumePollTimeoutMs = 45_000

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function parseUtcTimestamp(value) {
  assert.equal(typeof value, 'string')
  assert.match(value, rfc3339UtcPattern)
  const parsed = Date.parse(value)
  assert.ok(Number.isFinite(parsed))
  return parsed
}

function coordinatorOperator(origin, authorization) {
  const runPath = (runId, action) => {
    assert.equal(typeof runId, 'string')
    assert.match(runId, uuidPattern)
    return `/v1/runs/${runId}/${action}`
  }
  const get = async path => {
    const response = await fetch(new URL(path, origin), {
      headers: { Authorization: authorization, Accept: 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(8_000),
    })
    assert.equal(response.status, 200)
    return response.json()
  }
  const post = (path, body) => fetch(new URL(path, origin), {
    method: 'POST',
    headers: {
      Authorization: authorization,
      Accept: 'application/json',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(body),
    redirect: 'error',
    signal: AbortSignal.timeout(8_000),
  })
  return {
    listRuns: () => get('/v1/runs'),
    inspectRun: runId => get(runPath(runId, 'inspect')),
    checkWait: async (runId, step) => {
      assert.equal(typeof step, 'string')
      assert.ok(step.length > 0)
      const response = await post(runPath(runId, 'check'), { step })
      return {
        status: response.status,
        contentType: response.headers.get('content-type') ?? '',
        body: await response.json(),
      }
    },
    retrySame: async (runId, reasonCode) => {
      assert.equal(typeof reasonCode, 'string')
      assert.ok(reasonCode.length > 0)
      const response = await post(runPath(runId, 'retry-same'), { reasonCode })
      assert.equal(response.status, 200)
      return response.json()
    },
  }
}

function procedureInput(party, delayMs) {
  return { personId: party, sendAfter: new Date(Date.now() + delayMs).toISOString() }
}

export async function checkGuardianMachineRefusal(dev, run, loopback, party, callMachine) {
  const { origin, authorization } = await guardianStep('operator token', () =>
    productAuth(dev, run, loopback, 'procedure-operator', 'coordinator'))
  const operator = coordinatorOperator(origin, authorization)
  const assertNoRuns = async () => {
    assert.deepEqual(await operator.listRuns(), { runs: [] })
  }
  await guardianStep('machine refusal', async () => {
    await assertNoRuns()
    const { code, stdout } = await callMachine({
      name: 'start-procedure',
      role: 'procedure-starter',
      key: randomUUID(),
      body: procedureInput(party, 60_000),
    })
    assert.equal(code, 1)
    assert.deepEqual(JSON.parse(stdout), { code: 'call-context.required' })
    await assertNoRuns()
  })
  return Object.freeze({
    inspectRun: operator.inspectRun,
    checkWait: operator.checkWait,
    retrySame: operator.retrySame,
  })
}

export async function prepareGuardianDocument(dev, run, loopback) {
  await guardianStep('disclosure check', async () => {
    const manifest = await readFile(join(dirname(run.logs), 'application-preview', 'manifest.json'), 'utf8')
    const published = JSON.stringify([run, JSON.parse(manifest)])
    assert.ok(!/"(?:key_file|privateKeyRef|signingKeyRef|kty|mandateChecks|callContext)"/u.test(published))
    assert.ok(!/secret:file\/|documents-mandate-civil-register-key|session-call-context-(?:key|jwks)/u.test(published))
  })
  const registrar = await guardianStep('registrar token', () =>
    productWriter(dev, run, loopback, 'registrar', 'breg'))
  const party = await guardianStep('child registration', async () => {
    const response = await registrar('/v1/records/persons?accessProfile=registrar', {
      data: { fullName: 'Child One', birthDate: '2018-04-12' },
    })
    const { recordId } = (await response.json()).data
    assert.ok(recordId)
    return recordId
  })
  const revoke = await guardianStep('guardianship registration', async () => {
    const response = await registrar('/v1/records/guardianships?accessProfile=registrar', {
      data: {
        person: party, guardianPrincipal: 'synthetic-guardian', active: true,
        validFrom: '2020-01-01T00:00:00Z', validUntil: '2036-04-12T00:00:00Z',
      },
    })
    const { recordId } = (await response.json()).data
    const etag = response.headers.get('ETag')
    assert.ok(recordId && etag)
    const path = `/v1/records/guardianships/${recordId}?accessProfile=registrar`
    return async () => {
      const revoked = await registrar(path, [
        { op: 'replace', path: '/data/active', value: false },
      ], etag)
      const revokedEtag = revoked.headers.get('ETag')
      assert.ok(revokedEtag && revokedEtag !== etag)
      return () => registrar(path, [
        { op: 'replace', path: '/data/active', value: true },
      ], revokedEtag)
    }
  })
  const documentId = await guardianStep('document reservation', async () => {
    const reader = await productWriter(dev, run, loopback, 'reader', 'documents')
    const response = await reader('/v1/documents', {
      // The citizen's sign-in subject and the child's register UUID are separate identifiers.
      policyId: 'citizen-delivery', custodian: { subject: 'starter-citizen' }, party,
      mediaType: 'application/pdf', length: 16, expectedDigest: 'sha256:' + 'a'.repeat(64),
    })
    const { id, party: reservedParty } = (await response.json()).document
    assert.ok(typeof id === 'string' && id)
    assert.equal(reservedParty, party)
    return id
  })
  return { party, documentId, revoke }
}

function assertProcedureInspection(inspection, procedure, { failureCode = null, checkFailureCode = true, inFlightMutation = null } = {}) {
  assert.ok(isPlainObject(inspection))
  assert.ok(isPlainObject(inspection.run))
  assert.ok(Array.isArray(inspection.steps))
  assert.ok(Array.isArray(inspection.effects))
  assert.ok(Array.isArray(inspection.waits))
  assert.equal(inspection.run.runId, procedure.runId)
  assert.equal(inspection.run.workflow, procedureWorkflowName)
  assert.equal(inspection.run.workflowRevision, procedure.workflowRevision)
  // The run reports its current step's mark. A caller that names an in-flight
  // mutation checks that mark against the leased step itself.
  if (inFlightMutation === null || inspection.run.step !== inFlightMutation) assert.equal(inspection.run.uncertain, false)
  if (checkFailureCode) assert.equal(inspection.run.failureCode, failureCode)
  assert.equal(inspection.run.restoreReviewRequired, false)
  assert.equal(inspection.run.cancelRequested, false)
  assert.equal(inspection.run.authoredCancelRequested, false)
}

function assertNoEffectsOrWaits(inspection) {
  assert.deepEqual(inspection.effects, [])
  assert.deepEqual(inspection.waits, [])
}

function assertDeliveredStep(step) {
  assert.ok(isPlainObject(step))
  assert.equal(step.state, 'delivered')
  assert.equal(step.nextDueAt, null)
  assert.equal(step.uncertain, false)
  assert.equal(step.failureCode, null)
  assert.ok(Number.isInteger(step.attempt) && step.attempt >= 1)
}

function indexSteps(steps, expectedNames) {
  const byName = new Map()
  for (const step of steps) {
    assert.ok(isPlainObject(step) && typeof step.step === 'string')
    assert.equal(byName.has(step.step), false)
    byName.set(step.step, step)
  }
  assert.deepEqual([...byName.keys()].sort(), expectedNames)
  return byName
}

function assertAcceptedSubmitEffect(inspection, expectedOperationRevision) {
  return assertSubmitEffect(inspection, 'accepted', expectedOperationRevision)
}

// Coordinator marks a mutating call uncertain when it commits the intent to
// send, and clears the mark in the transaction that records the answer. In
// between, the submit step stays leased and its effect reads unknown.
function assertSubmitInFlight(inspection, submit) {
  assert.equal(inspection.run.uncertain, submit.uncertain)
  if (!submit.uncertain) {
    if (inspection.effects.length > 0) assertAcceptedSubmitEffect(inspection)
    return
  }
  assert.equal(submit.state, 'leased')
  assertSubmitEffect(inspection, 'unknown')
}

function assertSubmitEffect(inspection, state, expectedOperationRevision) {
  assert.equal(inspection.effects.length, 1)
  const [effect] = inspection.effects
  assert.ok(isPlainObject(effect))
  assert.equal(effect.step, 'submit-enrolment')
  assert.deepEqual(effect.operation, submitProposalOperation)
  assert.equal(typeof effect.operationRevision, 'string')
  assert.match(effect.operationRevision, revisionPattern)
  if (expectedOperationRevision !== undefined) assert.equal(effect.operationRevision, expectedOperationRevision)
  assert.equal(effect.state, state)
  return effect.operationRevision
}

function assertProposalStepsBase(inspection) {
  const steps = indexSteps(inspection.steps, proposalRunningSteps)
  for (const name of proposalDeliveredSteps) assertDeliveredStep(steps.get(name))
  return steps.get('await-proposal')
}

function assertProposalWaitBase(inspection, baseline, { allowAdvancedObservation = false } = {}) {
  assert.equal(inspection.waits.length, 1)
  const [waitStatus] = inspection.waits
  assert.ok(isPlainObject(waitStatus))
  assert.equal(waitStatus.step, 'await-proposal')
  assert.equal(waitStatus.acceptedStep, 'submit-enrolment')
  assert.equal(waitStatus.completion, 'proposal')
  assert.equal(typeof waitStatus.completionRevision, 'string')
  assert.match(waitStatus.completionRevision, revisionPattern)
  if (baseline) assert.equal(waitStatus.completionRevision, baseline.completionRevision)
  assert.equal(waitStatus.minimumIntervalSeconds, 30)
  assert.ok(Number.isInteger(waitStatus.observationLimit) && waitStatus.observationLimit > 1)
  if (baseline) assert.equal(waitStatus.observationLimit, baseline.observationLimit)
  assert.equal(Object.hasOwn(waitStatus, 'requestLink'), false)
  const { lastObservation } = waitStatus
  assert.ok(isPlainObject(lastObservation))
  assert.deepEqual(Object.keys(lastObservation).sort(), ['observedAt', 'state', 'stateSince', 'submissionVersion', 'turn'])
  assert.equal(lastObservation.state, 'submitted')
  assert.equal(lastObservation.turn, 'official')
  assert.equal(lastObservation.submissionVersion, 1)
  const observedMs = parseUtcTimestamp(lastObservation.observedAt)
  const stateSinceMs = parseUtcTimestamp(lastObservation.stateSince)
  if (allowAdvancedObservation) {
    assert.ok(baseline)
    assert.ok(observedMs > baseline.observedMs)
    assert.equal(stateSinceMs, baseline.stateSinceMs)
    assert.ok(stateSinceMs < observedMs)
  } else {
    assert.equal(stateSinceMs, observedMs)
    if (baseline) {
      assert.equal(observedMs, baseline.observedMs)
      assert.equal(stateSinceMs, baseline.stateSinceMs)
    }
  }
  const notBeforeMs = parseUtcTimestamp(waitStatus.notBefore)
  const timeoutMs = parseUtcTimestamp(waitStatus.timeoutAt)
  if (baseline) assert.equal(timeoutMs, baseline.timeoutMs)
  return { waitStatus, observedMs, stateSinceMs, notBeforeMs, timeoutMs }
}

function assertProposalFirstObservation(inspection, proposal) {
  assertProcedureInspection(inspection, proposal)
  const operationRevision = assertAcceptedSubmitEffect(inspection)
  assert.equal(inspection.run.state, 'running')
  assert.equal(inspection.run.step, 'await-proposal')
  assert.equal(inspection.run.outcome, null)
  assert.equal(inspection.run.output, null)
  const awaitStep = assertProposalStepsBase(inspection)
  assert.equal(awaitStep.state, 'pending')
  assert.ok(Number.isInteger(awaitStep.generation) && awaitStep.generation >= 2)
  assert.equal(awaitStep.attempt, 0)
  assert.equal(awaitStep.uncertain, false)
  assert.equal(awaitStep.failureCode, null)
  const { waitStatus, observedMs, stateSinceMs, notBeforeMs, timeoutMs } = assertProposalWaitBase(inspection)
  assert.equal(waitStatus.observations, 1)
  assert.ok(waitStatus.observationLimit > waitStatus.observations)
  const nextObservationMs = parseUtcTimestamp(waitStatus.nextObservationAt)
  assert.ok(observedMs < notBeforeMs && notBeforeMs < nextObservationMs && nextObservationMs <= timeoutMs)
  assert.equal(parseUtcTimestamp(inspection.run.nextDueAt), nextObservationMs)
  assert.equal(parseUtcTimestamp(awaitStep.nextDueAt), nextObservationMs)
  return {
    operationRevision,
    completionRevision: waitStatus.completionRevision,
    generation: awaitStep.generation,
    observations: waitStatus.observations,
    observationLimit: waitStatus.observationLimit,
    observedMs,
    stateSinceMs,
    notBeforeMs,
    nextObservationMs,
    timeoutMs,
  }
}

function assertProposalCheckScheduled(result, proposal, baseline) {
  assert.equal(result.status, 200)
  const { body } = result
  assert.ok(isPlainObject(body))
  assert.deepEqual(Object.keys(body).sort(), ['nextObservationAt', 'observationLimit', 'observations', 'runId', 'step'])
  assert.equal(body.runId, proposal.runId)
  assert.equal(body.step, 'await-proposal')
  assert.equal(body.observationLimit, baseline.observationLimit)
  if (body.nextObservationAt === null) {
    assert.ok(body.observations === baseline.observations || body.observations === baseline.observations + 1)
  } else {
    assert.equal(body.observations, baseline.observations)
    const nextMs = parseUtcTimestamp(body.nextObservationAt)
    assert.ok(nextMs >= baseline.notBeforeMs && nextMs < baseline.nextObservationMs && nextMs <= baseline.timeoutMs)
  }
}

function assertProposalHeld(inspection, proposal, baseline) {
  assertProcedureInspection(inspection, proposal, { failureCode: 'mandate-not-held' })
  assertAcceptedSubmitEffect(inspection, baseline.operationRevision)
  assert.equal(inspection.run.state, 'attention')
  assert.equal(inspection.run.step, 'await-proposal')
  assert.equal(inspection.run.outcome, null)
  assert.equal(inspection.run.output, null)
  assert.equal(inspection.run.nextDueAt, null)
  const awaitStep = assertProposalStepsBase(inspection)
  assert.equal(awaitStep.state, 'dead-lettered')
  assert.equal(awaitStep.generation, baseline.generation)
  assert.ok(Number.isInteger(awaitStep.attempt) && awaitStep.attempt >= 1)
  assert.equal(awaitStep.nextDueAt, null)
  assert.equal(awaitStep.uncertain, false)
  assert.equal(awaitStep.failureCode, 'mandate-not-held')
  const { waitStatus, notBeforeMs } = assertProposalWaitBase(inspection, baseline)
  assert.equal(waitStatus.nextObservationAt, null)
  assert.equal(waitStatus.observations, baseline.observations + 1)
  assert.ok(notBeforeMs > baseline.notBeforeMs)
  return { generation: awaitStep.generation, observations: waitStatus.observations, notBeforeMs }
}

function assertProposalCheckNotWaiting(result) {
  assert.equal(result.status, 409)
  assert.match(result.contentType, problemJsonPattern)
  assert.ok(isPlainObject(result.body))
  assert.equal(result.body.status, 409)
  assert.equal(result.body.code, 'check.not-waiting')
  assert.equal(result.body.type, checkNotWaitingProblemType)
}

function assertProposalRetryScheduled(body, proposal) {
  assert.ok(isPlainObject(body))
  assert.deepEqual(Object.keys(body).sort(), ['runId', 'status'])
  assert.equal(body.runId, proposal.runId)
  assert.equal(body.status, 'retry-scheduled')
}

function assertProposalResumed(inspection, proposal, baseline, held) {
  assertProcedureInspection(inspection, proposal)
  assertAcceptedSubmitEffect(inspection, baseline.operationRevision)
  assert.equal(inspection.run.state, 'running')
  assert.equal(inspection.run.step, 'await-proposal')
  assert.equal(inspection.run.outcome, null)
  assert.equal(inspection.run.output, null)
  const awaitStep = assertProposalStepsBase(inspection)
  assert.equal(awaitStep.state, 'pending')
  assert.ok(Number.isInteger(awaitStep.generation) && awaitStep.generation >= held.generation + 2)
  assert.equal(awaitStep.attempt, 0)
  assert.equal(awaitStep.uncertain, false)
  assert.equal(awaitStep.failureCode, null)
  const { waitStatus, observedMs, notBeforeMs, timeoutMs } = assertProposalWaitBase(
    inspection,
    baseline,
    { allowAdvancedObservation: true },
  )
  assert.equal(waitStatus.observations, held.observations + 1)
  assert.ok(waitStatus.observationLimit > waitStatus.observations)
  assert.ok(observedMs >= held.notBeforeMs)
  assert.ok(notBeforeMs > held.notBeforeMs && observedMs < notBeforeMs)
  const nextObservationMs = parseUtcTimestamp(waitStatus.nextObservationAt)
  assert.ok(notBeforeMs < nextObservationMs && nextObservationMs <= timeoutMs)
  assert.equal(parseUtcTimestamp(inspection.run.nextDueAt), nextObservationMs)
  assert.equal(parseUtcTimestamp(awaitStep.nextDueAt), nextObservationMs)
}

function assertWaitingOnSend(inspection, procedure) {
  assertProcedureInspection(inspection, procedure)
  assertNoEffectsOrWaits(inspection)
  assert.equal(inspection.run.state, 'running')
  assert.equal(inspection.run.step, 'wait-for-send')
  assert.equal(inspection.run.outcome, null)
  assert.equal(inspection.run.output, null)
  const runDueMs = parseUtcTimestamp(inspection.run.nextDueAt)
  assert.equal(runDueMs, procedure.dueMs)
  assert.ok(runDueMs > Date.now())
  assert.equal(inspection.steps.length, 1)
  const [waitStep] = inspection.steps
  assert.ok(isPlainObject(waitStep))
  assert.equal(waitStep.step, 'wait-for-send')
  assert.equal(waitStep.state, 'pending')
  assert.equal(parseUtcTimestamp(waitStep.nextDueAt), procedure.dueMs)
  assert.equal(waitStep.uncertain, false)
  assert.equal(waitStep.failureCode, null)
}

function assertRefusedWithoutSubmit(inspection, procedure) {
  assertProcedureInspection(inspection, procedure)
  assertNoEffectsOrWaits(inspection)
  assert.equal(inspection.run.state, 'finished')
  assert.equal(inspection.run.step, 'read-refused')
  assert.equal(inspection.run.outcome, 'mandate-not-held')
  assert.equal(inspection.run.nextDueAt, null)
  assert.ok(isPlainObject(inspection.run.output))
  assert.deepEqual(Object.keys(inspection.run.output), ['refusalCode'])
  assert.deepEqual(inspection.run.output, { refusalCode: 'mandate-not-held' })
  const steps = indexSteps(inspection.steps, timedRefusalSteps)
  for (const step of steps.values()) assertDeliveredStep(step)
}

async function pollRunInspection(
  inspectRun,
  procedure,
  wait,
  isReady,
  { timeoutMs = inspectPollTimeoutMs, pollMs = inspectPollIntervalMs, ...inspectionOptions } = {},
) {
  const deadline = Date.now() + timeoutMs
  const maxPolls = Math.ceil(timeoutMs / pollMs)
  for (let attempt = 0; ; attempt++) {
    const inspection = await inspectRun(procedure.runId)
    assertProcedureInspection(inspection, procedure, inspectionOptions)
    if (isReady(inspection)) return inspection
    if (attempt >= maxPolls || Date.now() >= deadline) return inspection
    await wait(pollMs)
  }
}

function assertInFlightAwaitStep(inspection, awaitStep, waitStatus, expectedObservations, expectedNotBeforeMs) {
  if (awaitStep.state === 'pending') {
    assert.ok(Number.isInteger(awaitStep.attempt) && awaitStep.attempt >= 0)
    assert.equal(waitStatus.observations, expectedObservations)
    if (expectedNotBeforeMs !== undefined) {
      assert.equal(parseUtcTimestamp(waitStatus.notBefore), expectedNotBeforeMs)
      const nextMs = parseUtcTimestamp(waitStatus.nextObservationAt)
      assert.equal(parseUtcTimestamp(inspection.run.nextDueAt), nextMs)
      assert.equal(parseUtcTimestamp(awaitStep.nextDueAt), nextMs)
      return nextMs
    }
    return null
  }
  if (awaitStep.state === 'leased') {
    assert.ok(Number.isInteger(awaitStep.attempt) && awaitStep.attempt >= 1)
    assert.equal(inspection.run.nextDueAt, null)
    assert.equal(awaitStep.nextDueAt, null)
    assert.equal(waitStatus.nextObservationAt, null)
    assert.ok(waitStatus.observations === expectedObservations || waitStatus.observations === expectedObservations + 1)
    if (expectedNotBeforeMs !== undefined) {
      assert.ok(parseUtcTimestamp(waitStatus.notBefore) >= expectedNotBeforeMs)
    }
    return null
  }
  assert.fail('Unexpected await-proposal step state.')
}

function inspectUntilProposalObserved(inspectRun, proposal, wait) {
  return pollRunInspection(inspectRun, proposal, wait, inspection => {
    if (inspection.run.state !== 'running') return true
    const stepIndex = proposalStepOrder.indexOf(inspection.run.step)
    assert.ok(stepIndex >= 0)
    const steps = indexSteps(inspection.steps, proposalStepOrder.slice(0, stepIndex + 1).sort())
    for (const step of steps.values()) {
      if (stepIndex !== 2 || step.step !== 'submit-enrolment') assert.equal(step.uncertain, false)
      assert.equal(step.failureCode, null)
    }
    for (const name of proposalStepOrder.slice(0, stepIndex)) assertDeliveredStep(steps.get(name))
    if (stepIndex < 2) {
      assertNoEffectsOrWaits(inspection)
      return false
    }
    if (stepIndex === 2) {
      assert.deepEqual(inspection.waits, [])
      assertSubmitInFlight(inspection, steps.get('submit-enrolment'))
      return false
    }
    assertAcceptedSubmitEffect(inspection)
    assert.equal(inspection.waits.length, 1)
    const [waitStatus] = inspection.waits
    assert.ok(isPlainObject(waitStatus))
    if (Object.hasOwn(waitStatus, 'lastObservation')) return true
    const awaitStep = steps.get('await-proposal')
    assert.ok(Number.isInteger(awaitStep.generation) && awaitStep.generation >= 1)
    assertInFlightAwaitStep(inspection, awaitStep, waitStatus, 0)
    return false
  }, { inFlightMutation: 'submit-enrolment' })
}

function inspectUntilRefused(inspectRun, procedure, wait) {
  return pollRunInspection(inspectRun, procedure, wait, inspection => {
    assertNoEffectsOrWaits(inspection)
    if (inspection.run.state !== 'running') return true
    assert.ok(timedRefusalStepSet.has(inspection.run.step))
    for (const step of inspection.steps) {
      assert.ok(isPlainObject(step) && timedRefusalStepSet.has(step.step))
    }
    return false
  })
}

function inspectUntilProposalHeld(inspectRun, proposal, baseline, wait) {
  return pollRunInspection(inspectRun, proposal, wait, inspection => {
    if (inspection.run.state !== 'running') return true
    assert.equal(inspection.run.failureCode, null)
    assert.equal(inspection.run.step, 'await-proposal')
    assert.equal(inspection.run.outcome, null)
    assert.equal(inspection.run.output, null)
    assertAcceptedSubmitEffect(inspection, baseline.operationRevision)
    const awaitStep = assertProposalStepsBase(inspection)
    assert.equal(awaitStep.generation, baseline.generation)
    assert.equal(awaitStep.uncertain, false)
    assert.equal(awaitStep.failureCode, null)
    const { waitStatus } = assertProposalWaitBase(inspection, baseline)
    const nextMs = assertInFlightAwaitStep(inspection, awaitStep, waitStatus, baseline.observations, baseline.notBeforeMs)
    if (nextMs !== null) {
      assert.ok(nextMs >= baseline.notBeforeMs && nextMs < baseline.nextObservationMs && nextMs <= baseline.timeoutMs)
    }
    return false
  }, { checkFailureCode: false })
}

function inspectUntilProposalResumed(inspectRun, proposal, baseline, held, wait) {
  return pollRunInspection(inspectRun, proposal, wait, inspection => {
    if (inspection.run.step !== 'await-proposal'
        || inspection.run.outcome !== null
        || inspection.run.output !== null
        || inspection.effects.length !== 1
        || inspection.waits.length !== 1) return true
    const [waitStatus] = inspection.waits
    if (!isPlainObject(waitStatus) || !isPlainObject(waitStatus.lastObservation)) return true
    if (parseUtcTimestamp(waitStatus.lastObservation.observedAt) > baseline.observedMs) return true
    if (inspection.run.state !== 'running' && inspection.run.state !== 'attention') return true
    assertAcceptedSubmitEffect(inspection, baseline.operationRevision)
    const awaitStep = assertProposalStepsBase(inspection)
    if (awaitStep.state !== 'pending' && awaitStep.state !== 'leased') return true
    assert.equal(awaitStep.uncertain, false)
    if (inspection.run.state === 'attention') {
      assert.equal(inspection.run.failureCode, 'mandate-not-held')
      assert.equal(awaitStep.generation, held.generation + 1)
      assert.equal(awaitStep.failureCode, 'mandate-not-held')
    } else {
      assert.equal(inspection.run.failureCode, null)
      assert.ok(Number.isInteger(awaitStep.generation) && awaitStep.generation >= held.generation + 2)
      assert.equal(awaitStep.failureCode, null)
    }
    assertProposalWaitBase(inspection, baseline)
    const nextMs = assertInFlightAwaitStep(inspection, awaitStep, waitStatus, held.observations, held.notBeforeMs)
    if (nextMs !== null) {
      const floorMs = inspection.run.state === 'running' ? held.notBeforeMs : baseline.observedMs
      assert.ok(nextMs >= floorMs && nextMs <= baseline.timeoutMs)
    }
    return false
  }, {
    checkFailureCode: false,
    timeoutMs: proposalResumePollTimeoutMs,
    pollMs: proposalResumePollIntervalMs,
  })
}

export async function checkGuardianReads(page, { party, documentId, revoke }, wait, operator) {
  const get = path => page.evaluate(async path => {
    const response = await fetch(path, {
      headers: { 'Registry-Client': 'page' },
      cache: 'no-store',
      redirect: 'error',
      signal: AbortSignal.timeout(8_000),
    })
    return { status: response.status, body: await response.json() }
  }, path)
  const actingFor = await guardianStep('parties list', async () => {
    const { status, body } = await get('/registry/civil-register/v1/acting-for/parties')
    assert.equal(status, 200)
    assert.ok(typeof body.register === 'string' && body.register)
    const child = body.parties.find(item => item.party === party)
    assert.ok(child)
    return { register: body.register, party: child.party }
  })
  const choice = method => page.evaluate(async ({ method, actingFor }) => {
    const response = await fetch('/session/acting-for', {
      method,
      headers: { 'Registry-Client': 'page', 'Content-Type': 'application/json' },
      body: method === 'PUT' ? JSON.stringify(actingFor) : undefined,
      redirect: 'error',
      signal: AbortSignal.timeout(8_000),
    })
    return response.status
  }, { method, actingFor })
  const confirmChoice = async () => {
    const me = await get('/session/me')
    assert.equal(me.status, 200)
    assert.deepEqual(me.body.actingFor, actingFor)
  }
  const read = () => get('/api/functions/read-document?documentId=' + encodeURIComponent(documentId))
  const startProcedureCall = body => page.evaluate(async ({ key, body }) => {
    const response = await fetch('/api/functions/start-procedure', {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
        'Idempotency-Key': key,
        'Registry-Client': 'page',
      },
      body: JSON.stringify(body),
      cache: 'no-store',
      redirect: 'error',
      signal: AbortSignal.timeout(8_000),
    })
    return { status: response.status, body: await response.json() }
  }, { key: randomUUID(), body })
  await guardianStep('party choice', async () => assert.equal(await choice('PUT'), 204))
  try {
    await guardianStep('choice confirmation', confirmChoice)
    await guardianStep('represented read', async () => {
      assert.deepEqual(await read(), { status: 200, body: { id: documentId, party } })
    })
    const startProcedureRun = async delayMs => {
      const input = procedureInput(party, delayMs)
      const { status, body } = await startProcedureCall(input)
      assert.equal(status, 200)
      assert.ok(isPlainObject(body))
      assert.deepEqual(Object.keys(body).sort(), ['runId', 'state', 'workflow', 'workflowRevision'])
      assert.equal(body.workflow, procedureWorkflowName)
      assert.equal(typeof body.workflowRevision, 'string')
      assert.match(body.workflowRevision, revisionPattern)
      assert.equal(typeof body.runId, 'string')
      assert.match(body.runId, uuidPattern)
      assert.equal(body.state, 'running')
      await confirmChoice()
      return {
        runId: body.runId,
        workflowRevision: body.workflowRevision,
        dueMs: parseUtcTimestamp(input.sendAfter),
      }
    }
    const proposal = await guardianStep('proposal start', () => startProcedureRun(0))
    const firstObservation = await guardianStep('proposal observation', async () => {
      assert.equal(typeof operator?.inspectRun, 'function')
      return assertProposalFirstObservation(
        await inspectUntilProposalObserved(operator.inspectRun, proposal, wait),
        proposal,
      )
    })
    const procedure = await guardianStep('procedure start', async () => {
      const started = await startProcedureRun(45_000)
      assert.notEqual(started.runId, proposal.runId)
      assert.equal(started.workflowRevision, proposal.workflowRevision)
      return started
    })
    await guardianStep('procedure timer', async () => {
      assert.equal(typeof operator?.inspectRun, 'function')
      assertWaitingOnSend(await operator.inspectRun(procedure.runId), procedure)
    })
    const restore = await guardianStep('revocation', async () => {
      const restoreMandate = await revoke()
      assert.ok(Date.now() < procedure.dueMs)
      return restoreMandate
    })
    await guardianStep('revoked read', async () => {
      await wait(60_000)
      assert.deepEqual(await read(), { status: 404, body: { code: 'resource.not-found' } })
      // Losing the choice can also hide the document, and clearing an empty choice succeeds.
      await confirmChoice()
    })
    await guardianStep('procedure refusal', async () => {
      assertRefusedWithoutSubmit(await inspectUntilRefused(operator.inspectRun, procedure, wait), procedure)
    })
    const checkCompletedHold = await guardianStep('proposal check', async () => {
      assert.equal(typeof operator?.checkWait, 'function')
      assert.ok(Date.now() >= firstObservation.notBeforeMs)
      const result = await operator.checkWait(proposal.runId, 'await-proposal')
      if (result.status === 409) {
        assertProposalCheckNotWaiting(result)
        return true
      }
      assertProposalCheckScheduled(result, proposal, firstObservation)
      return false
    })
    const heldObservation = await guardianStep('proposal hold', async () => {
      const inspection = checkCompletedHold
        ? await operator.inspectRun(proposal.runId)
        : await inspectUntilProposalHeld(operator.inspectRun, proposal, firstObservation, wait)
      const held = assertProposalHeld(inspection, proposal, firstObservation)
      assertProposalCheckNotWaiting(await operator.checkWait(proposal.runId, 'await-proposal'))
      return held
    })
    await guardianStep('mandate restoration', async () => {
      assert.equal(typeof restore, 'function')
      await restore()
    })
    await guardianStep('proposal retry', async () => {
      assert.equal(typeof operator?.retrySame, 'function')
      assertProposalRetryScheduled(
        await operator.retrySame(proposal.runId, 'receiver-recovered'),
        proposal,
      )
    })
    await guardianStep('proposal resume', async () => {
      assertProposalResumed(
        await inspectUntilProposalResumed(operator.inspectRun, proposal, firstObservation, heldObservation, wait),
        proposal,
        firstObservation,
        heldObservation,
      )
      await confirmChoice()
    })
  } finally {
    await guardianStep('clearing the choice', async () => assert.equal(await choice('DELETE'), 204))
  }
}

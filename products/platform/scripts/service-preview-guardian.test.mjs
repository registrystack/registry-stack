import assert from 'node:assert/strict'
import { mkdir, mkdtemp, readFile, readdir, realpath, rm, stat, writeFile } from 'node:fs/promises'
import { createRequire, registerHooks } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join, relative, sep } from 'node:path'
import { after, test } from 'node:test'

import { RegistryError, Transport } from '../../../clients/typescript/core.ts'
import { Client as Coordinator } from '../../../clients/typescript/generated/coordinator.ts'
import { expectRetrySafe, fakeContext } from '../../../clients/typescript/functions/testing.ts'
import { checkGuardianMachineRefusal, guardianStep, stageGuardianPreview } from './service-preview-guardian.mjs'
import {
  browserGuardianProbe, callGuardianFunction, generateGuardianActionContract, startGuardian,
} from './service-preview-session-probes.mjs'

const { parse: parseYaml } = createRequire(new URL('../../../clients/typescript/package.json', import.meta.url))('yaml')

async function stage(t, project) {
  if (!project) {
    project = await mkdtemp(join(tmpdir(), 'guardian-preview-'))
    t.after(() => rm(project, { recursive: true }))
  }
  // Only the archive copy and lock pin run offline. No install or unpack.
  const path = new URL('../../../clients/typescript/package.json', import.meta.url)
  const { version, dependencies } = JSON.parse(await readFile(path, 'utf8'))
  await stageGuardianPreview(project, { path, version, dependencies, integrity: 'fixture' })
  return project
}

let sharedStaged
let sharedStagedDir
function stagedPreview() {
  return (sharedStaged ??= (async () => {
    const project = await mkdtemp(join(tmpdir(), 'guardian-preview-'))
    sharedStagedDir = project
    await stage(null, project)
    const read = name => readFile(join(project, name), 'utf8')
    const [register, documents, workflow, runtime, service, dev] = await Promise.all([
      read('registry/registry.yaml'),
      read('documents/documents.yaml'),
      read('coordinator/workflow.yaml'),
      read('coordinator/runtime.yaml'),
      read('service.yaml'),
      read('dev.yaml'),
    ])
    const [sourceRegister, starterService, starterDev] = (await Promise.all([
      readFile(new URL('../../breg/examples/guardian-for-child/registry.yaml', import.meta.url), 'utf8'),
      readFile(new URL('../../documents/examples/development-starter/service.yaml', import.meta.url), 'utf8'),
      readFile(new URL('../../documents/examples/development-starter/dev.yaml', import.meta.url), 'utf8'),
    ])).map(text => parseYaml(text))
    return {
      project,
      read,
      text: { register, documents, workflow, runtime, service, dev },
      yaml: {
        register: parseYaml(register),
        workflow: parseYaml(workflow),
        runtime: parseYaml(runtime),
        service: parseYaml(service),
        dev: parseYaml(dev),
        sourceRegister,
        starterService,
        starterDev,
      },
    }
  })())
}

after(async () => {
  if (sharedStagedDir) await rm(sharedStagedDir, { recursive: true, force: true })
})

test('the guardian preview binds native projects and journeys with only a direct parties list GET', async () => {
  const { project, read, text: { register, documents, service, dev } } = await stagedPreview()
  for (const [target, source] of [
    ['registry/tests/journeys.yaml', '../../breg/examples/guardian-for-child/tests/journeys.yaml'],
    ['dev-journeys.yaml', '../../documents/examples/development-starter/dev-journeys.yaml'],
  ]) {
    assert.equal(await read(target), await readFile(new URL(source, import.meta.url), 'utf8'))
  }
  assert.match(register, /\n  id: guardian-for-child\n/u)
  assert.ok(register.includes(`
  checker:
    actorKind: service
    principalClaim: sub
    requesterClients: [check-client]
    requiredScopes: [mandates:verify]
    permissions:
      mandateChecks: [guardianship]
`))
  assert.ok(documents.includes(`
  citizen-delivery:
    representation:
      register: civil-register
      mandateSources: [guardianship]
      representativeProfiles: [citizen]
`))
  assert.doesNotMatch(service + dev + documents + register, /clientCredentials|privateKeyRef|signingKeyRef|secret:|callContext:/u)
  assert.deepEqual((await readdir(join(project, 'functions'))).sort(), ['read-document', 'start-procedure'])
  assert.match(await read('web/public/index.html'), /<title>.+<\/title>/u)
  assert.ok(await read('web/src/page.ts'))
  const files = await readdir(project, { recursive: true })
  assert.deepEqual(files.filter(file => /(?:runtime|session).*\.yaml$/u.test(file)), ['coordinator/runtime.yaml'])
})

test('the guardian preview stages a manual enrolment Proposal and stated-actor Coordinator BReg profile', async () => {
  const { yaml: { sourceRegister: source, register } } = await stagedPreview()

  // Existing guardianship membership admits the dedicated service profile alongside guardian.
  assert.deepEqual(register.recordTypes.guardianship.membership, {
    ...source.recordTypes.guardianship.membership,
    profiles: ['guardian', 'guardian-coordinator'],
  })

  // Existing immediate Action and human grants stay intact alongside the manual Proposal.
  assert.deepEqual(Object.keys(register.actions).sort(), ['propose-enrolment', 'submit-enrolment'])
  assert.deepEqual(register.actions['submit-enrolment'], source.actions['submit-enrolment'])
  const proposal = register.actions['propose-enrolment']
  assert.deepEqual(Object.keys(proposal).sort(), ['description', 'execution', 'inputs', 'label', 'plan'])
  assert.deepEqual(proposal.execution, {
    mode: 'proposal',
    proposal: {
      review: { type: 'none' },
      application: { mode: 'manual' },
      retention: { mode: 'operator-erase' },
    },
  })
  assert.deepEqual(proposal.inputs, source.actions['submit-enrolment'].inputs)
  assert.deepEqual(proposal.plan, source.actions['submit-enrolment'].plan)

  assert.deepEqual(Object.keys(register.accessProfiles).sort(), ['checker', 'guardian', 'guardian-coordinator', 'registrar'])
  assert.deepEqual(register.accessProfiles.registrar, source.accessProfiles.registrar)
  assert.deepEqual(register.accessProfiles.guardian, source.accessProfiles.guardian)

  // Dedicated service profile states the actor on every grant and omits person readableFields.
  const profile = register.accessProfiles['guardian-coordinator']
  const actingFor = { sourceLabel: 'guardian-procedure' }
  const personBoundary = [{ field: 'id', membership: 'guardianship' }]
  const targets = [
    { recordType: 'person', rowBoundaries: personBoundary },
    { recordType: 'enrolment', rowBoundaries: [{ field: 'person', membership: 'guardianship' }] },
  ]
  assert.deepEqual(profile, {
    label: 'Guardian Coordinator',
    actorKind: 'service',
    principalClaim: 'sub',
    requesterClients: ['guardian-coordinator'],
    requiredScopes: ['registry:guardianship:procedure'],
    permissions: {
      records: [{ recordType: 'person', actingFor, rowBoundaries: personBoundary, operations: ['get'] }],
      actions: [{ action: 'propose-enrolment', actingFor, operations: ['start'], targets }],
      proposals: [{ action: 'propose-enrolment', actingFor, operations: ['get', 'submit'], party: 'owner', targets }],
    },
  })
  assert.equal(Object.hasOwn(profile.permissions.records[0], 'readableFields'), false)

  // Dedicated scope stays distinct from existing profiles.
  const otherScopes = Object.entries(register.accessProfiles)
    .filter(([name]) => name !== 'guardian-coordinator')
    .flatMap(([, entry]) => entry.requiredScopes)
  assert.ok(!otherScopes.includes(profile.requiredScopes[0]))
})

test('the guardian preview stages the context-acting Coordinator workflow without baking contract revisions', async () => {
  const { project, text: { workflow: workflowSource }, yaml: { workflow: doc } } = await stagedPreview()

  // Dynamic BReg action-contract export stays deferred; workflow and runtime config are staged.
  assert.deepEqual((await readdir(join(project, 'coordinator'))).sort(), ['runtime.yaml', 'workflow.yaml'])
  assert.doesNotMatch(workflowSource, /sha256:|clientCredentials|privateKeyRef|signingKeyRef|secret:|callContext:/u)
  assert.doesNotMatch(workflowSource, /\b(?:domainData|readableFields|fullName|full-name|birthDate|birth-date)\b/u)

  assert.deepEqual(Object.keys(doc).sort(), ['apiVersion', 'contracts', 'kind', 'operations', 'project', 'workflow'])
  assert.deepEqual(
    { apiVersion: doc.apiVersion, kind: doc.kind, project: doc.project, contracts: doc.contracts },
    {
      apiVersion: 'id.registrystack.org/formats/coordinator/project/v1',
      kind: 'CoordinatorProject',
      project: { id: procedureWorkflow, version: '1' },
      contracts: { 'civil-register': { type: 'breg', source: 'generated/action-contracts.json' } },
    },
  )

  assert.deepEqual(doc.operations, {
    'read-person': { uses: 'breg.read-record/v1', connection: 'civil-register' },
    'propose-enrolment': {
      uses: 'breg.submit-proposal/v1',
      connection: 'civil-register',
      action: { contract: 'civil-register', id: 'propose-enrolment' },
    },
  })

  // Context actingFor carries no party pointer; input accepts only {personId, sendAfter}.
  const { workflow } = doc
  assert.deepEqual(Object.keys(workflow).sort(), ['actingFor', 'deadlineSeconds', 'input', 'outcomes', 'start', 'steps'])
  assert.deepEqual(workflow.actingFor, { type: 'context' })
  assert.deepEqual(workflow.input, {
    type: 'object',
    additionalProperties: false,
    required: ['personId', 'sendAfter'],
    properties: {
      personId: { type: 'string', format: 'uuid' },
      sendAfter: { type: 'string', format: 'date-time' },
    },
  })
  assert.equal(workflow.start, 'wait-for-send')
  const { timeoutSeconds } = workflow.steps['await-proposal']
  assert.ok(timeoutSeconds >= 1 && timeoutSeconds <= 90 * 86_400 && timeoutSeconds < workflow.deadlineSeconds)

  // Every declared step is reachable from wait-for-send and every outcome is used without leaking personal data.
  const terminalOutcomes = ['applied', 'rejected', 'cancelled', 'returned', 'proposal-timed-out']
  assert.deepEqual(workflow.steps, {
    'wait-for-send': {
      type: 'wait-until',
      waitUntil: { type: 'input', path: '/sendAfter' },
      next: 'read-person',
    },
    'read-person': {
      type: 'call',
      operation: 'read-person',
      as: 'party',
      input: {
        type: 'fields',
        fields: { collection: { type: 'literal', value: 'persons' }, recordId: { type: 'input', path: '/personId' } },
      },
      next: 'submit-enrolment',
      onDeclaredRefusal: 'read-refused',
    },
    'submit-enrolment': {
      type: 'call',
      operation: 'propose-enrolment',
      as: 'party',
      input: {
        type: 'fields',
        fields: {
          input: {
            type: 'fields',
            fields: { personId: { type: 'input', path: '/personId' }, schoolName: { type: 'literal', value: 'River Primary' } },
          },
        },
      },
      next: 'await-proposal',
      onDeclaredRefusal: 'submit-refused',
    },
    'await-proposal': {
      type: 'wait-for',
      completion: { step: 'submit-enrolment', name: 'proposal' },
      timeoutSeconds: 86_400,
      next: 'proposal-outcome',
      onTimeout: 'proposal-timed-out',
    },
    'proposal-outcome': {
      type: 'choose',
      choose: { type: 'step', step: 'await-proposal', path: '/outcome' },
      cases: { applied: 'applied', rejected: 'rejected', cancelled: 'cancelled', returned: 'returned' },
    },
    'read-refused': { type: 'finish', outcome: 'mandate-not-held', output: { type: 'step', step: 'read-person' } },
    'submit-refused': { type: 'finish', outcome: 'mandate-not-held', output: { type: 'step', step: 'submit-enrolment' } },
    ...Object.fromEntries(terminalOutcomes.map(outcome => [outcome, { type: 'finish', outcome }])),
  })

  assert.deepEqual(workflow.outcomes, {
    'mandate-not-held': {
      type: 'object',
      additionalProperties: false,
      required: ['refusalCode'],
      properties: { refusalCode: { type: 'string', const: 'mandate-not-held' } },
    },
    ...Object.fromEntries(terminalOutcomes.map(outcome => [outcome, { type: 'null' }])),
  })
})

test('the guardian preview stages the minimal Coordinator runtime with placeholder references and separate requester and operator profiles', async () => {
  const { text: { runtime: runtimeText }, yaml: { runtime, workflow, register, dev } } = await stagedPreview()

  // Placeholder references only: no Session verifier, task authority, static JWKS or embedded key material.
  assert.match(runtimeText, /^# yaml-language-server: \$schema=https:\/\/id\.registrystack\.org\/schemas\/coordinator\/runtime\/runtime\.v1\.schema\.json\n/u)
  assert.doesNotMatch(runtimeText, /callContext:|clientCredentials|privateKeyRef|taskAuthority|jwksSource:|BEGIN /u)

  const bregProfile = register.accessProfiles['guardian-coordinator']
  assert.deepEqual(Object.keys(runtime).sort(), [
    'apiVersion', 'connections', 'database', 'deployment', 'kind', 'namespace', 'secretProviders',
  ])
  assert.equal(runtime.apiVersion, 'id.registrystack.org/formats/coordinator/runtime/v1')
  assert.equal(runtime.kind, 'CoordinatorRuntimeConfig')
  assert.equal(runtime.namespace, 'coordinator_guardian_procedure')
  assert.deepEqual(runtime.secretProviders, { environment: {}, file: { root: '/run/registry-coordinator/secrets' } })
  assert.deepEqual(runtime.database, {
    runtimeUrlRef: 'secret:env/COORDINATOR_DATABASE_URL',
    migrationUrlRef: 'secret:env/COORDINATOR_MIGRATION_URL',
  })

  assert.deepEqual(Object.keys(runtime.connections), ['civil-register'])
  assert.deepEqual(runtime.connections['civil-register'], {
    type: 'breg',
    baseUrl: 'https://civil-register.example.org',
    profile: 'guardian-coordinator',
    authorization: {
      tokenEndpoint: 'https://identity.guardian-for-child.example.test/oauth/token',
      clientAssertionAudience: 'https://identity.guardian-for-child.example.test',
      clientId: bregProfile.requesterClients[0],
      signingKeyRef: 'secret:file/civil-register-client-key',
      resource: dev.audiences['civil-register'],
      scopes: bregProfile.requiredScopes,
    },
  })

  const { deployment } = runtime
  assert.deepEqual(Object.keys(deployment).sort(), [
    'activeStateKey', 'admissionKeyRef', 'auditFile', 'auditKeyRef', 'authentication',
    'databaseId', 'listener', 'operatorProfiles', 'recoveryProfiles', 'runtimeRole', 'stateKeys', 'workflows',
  ])
  assert.equal(deployment.databaseId, workflow.project.id)
  assert.equal(deployment.runtimeRole, 'coordinator_runtime')
  assert.deepEqual(deployment.operatorProfiles, [])
  assert.deepEqual(deployment.recoveryProfiles, [])
  assert.deepEqual(deployment.workflows, {
    [procedureWorkflow]: {
      package: { root: '/opt/registry-coordinator/package', expectedDigest: 'sha256:' + '0'.repeat(64) },
      startingProfiles: ['procedure-starter'],
      operatorProfiles: ['procedure-operator'],
      recoveryProfiles: ['procedure-operator'],
    },
  })
  assert.deepEqual(deployment.listener, { bind: '127.0.0.1:8108', tlsTermination: 'operator-controlled-upstream' })
  assert.equal(deployment.auditFile, '/var/lib/registry-coordinator/audit.jsonl')
  assert.equal(deployment.activeStateKey, 1)
  assert.deepEqual(deployment.stateKeys, { 1: { keyRef: 'secret:file/state-key-1' } })
  for (const ref of [
    deployment.auditKeyRef, deployment.admissionKeyRef, deployment.stateKeys['1'].keyRef,
    runtime.connections['civil-register'].authorization.signingKeyRef,
  ]) {
    assert.match(ref, /^secret:file\/[a-z][a-z0-9._-]{0,127}$/u)
  }

  // Dev injects authentication.callContext; accessProfiles separate the function requester from the recovery operator.
  const { authentication } = deployment
  assert.deepEqual(Object.keys(authentication).sort(), ['accessProfiles', 'issuers'])
  assert.deepEqual(authentication.issuers, {
    main: {
      issuer: 'https://identity.guardian-for-child.example.test',
      audience: 'urn:test:guardian-procedure',
      allowedClients: 'from-access-profiles',
    },
  })

  const expectedStarterClient = 'guardian-for-child-functions-procedure-starter'
  assert.deepEqual(authentication.accessProfiles, {
    'procedure-starter': {
      actsAs: 'requester',
      requesterClients: [expectedStarterClient],
      subjects: [expectedStarterClient],
      requiredScopes: ['coordinator:guardianship:start'],
    },
    'procedure-operator': {
      actsAs: 'operator',
      requesterClients: ['procedure-operator'],
      subjects: ['synthetic-operator'],
      requiredScopes: ['coordinator:guardianship:operate'],
    },
  })
})

test('the guardian preview wires service.yaml and dev.yaml for Coordinator without exposing Coordinator to the browser', async () => {
  const { yaml: { starterService, starterDev, service, dev, runtime, register } } = await stagedPreview()

  // One project per kind keeps singleton Coordinator spelling and kind-based bindings valid.
  assert.deepEqual(service.products, {
    breg: { projects: { 'civil-register': { path: 'registry' } } },
    documents: { path: 'documents' },
    coordinator: { projects: { 'guardian-procedure': { path: 'coordinator' } } },
  })
  assert.deepEqual(service.functions, {
    'read-document': {
      asCaller: ['documents'],
      callers: { page: { roles: ['guardian'] } },
    },
    'start-procedure': {
      asService: { role: 'procedure-starter', products: ['coordinator'] },
      callers: {
        page: { roles: ['guardian'] },
        machine: { roles: ['procedure-starter'] },
      },
    },
  })
  assert.equal(Object.hasOwn(service.functions['start-procedure'], 'asCaller'), false)

  // Existing starter and guardian roles stay intact beside the three Coordinator/BReg roles.
  assert.deepEqual(service.roles, {
    ...starterService.roles,
    registrar: { actorKind: 'human', accessProfiles: { breg: ['registrar'] } },
    guardian: { actorKind: 'human', accessProfiles: { breg: ['guardian'] } },
    checker: { actorKind: 'service', accessProfiles: { breg: ['checker'] } },
    'procedure-starter': { actorKind: 'service', accessProfiles: { coordinator: ['procedure-starter'] } },
    'procedure-operator': { actorKind: 'human', accessProfiles: { coordinator: ['procedure-operator'] } },
    'guardian-coordinator': { actorKind: 'service', accessProfiles: { breg: ['guardian-coordinator'] } },
  })

  // Distinct audiences align with runtime.yaml and stay disjoint from the functions caller audience.
  const serviceId = service.service.publicService
  assert.equal(dev.issuer, 'run')
  assert.equal(Object.hasOwn(dev, 'products'), false)
  assert.deepEqual(dev.audiences, {
    'civil-register': 'urn:test:register',
    'guardian-procedure': 'urn:test:guardian-procedure',
    documents: starterDev.audiences.documents,
  })
  assert.equal(dev.audiences['guardian-procedure'], runtime.deployment.authentication.issuers.main.audience)
  assert.equal(new Set([...Object.values(dev.audiences), `urn:registry:service:${serviceId}:functions`]).size, 4)

  // procedure-starter relies on the dev-generated function identity and stays out of dev.people.
  assert.equal(Object.hasOwn(dev.people, 'procedure-starter'), false)
  assert.deepEqual(dev.people, {
    ...starterDev.people,
    registrar: { subject: 'synthetic-registrar', client: 'registry-portal', roles: ['registrar'] },
    guardian: { subject: 'synthetic-guardian', client: 'citizen-portal', roles: ['guardian', 'citizen'] },
    checker: { subject: 'service', client: 'check-client', roles: ['checker'] },
    'procedure-operator': { subject: 'synthetic-operator', client: 'procedure-operator', roles: ['procedure-operator'] },
    'guardian-coordinator': { subject: 'guardian-coordinator', client: 'guardian-coordinator', roles: ['guardian-coordinator'] },
  })

  // Generated asService and machine-caller client IDs are distinct LocalIds and match runtime.yaml.
  const startFn = service.functions['start-procedure']
  const generatedServiceClient = `${serviceId}-functions-${startFn.asService.role}`
  const generatedMachineClient = `${serviceId}-functions-caller-${startFn.callers.machine.roles[0]}`
  assert.equal(generatedServiceClient, 'guardian-for-child-functions-procedure-starter')
  assert.equal(generatedMachineClient, 'guardian-for-child-functions-caller-procedure-starter')
  assert.notEqual(generatedServiceClient, generatedMachineClient)
  for (const id of [generatedServiceClient, generatedMachineClient]) {
    assert.match(id, /^[a-z][a-z0-9_-]{0,63}$/u)
  }
  const authoredClients = new Set(Object.values(dev.people).map(person => person.client))
  assert.equal(authoredClients.has(generatedServiceClient), false)
  assert.equal(authoredClients.has(generatedMachineClient), false)

  const coordProfiles = runtime.deployment.authentication.accessProfiles
  assert.deepEqual(coordProfiles['procedure-starter'].requesterClients, [generatedServiceClient])
  assert.deepEqual(coordProfiles['procedure-starter'].subjects, [generatedServiceClient])
  assert.deepEqual(coordProfiles['procedure-operator'].requesterClients, [dev.people['procedure-operator'].client])
  assert.deepEqual(coordProfiles['procedure-operator'].subjects, [dev.people['procedure-operator'].subject])

  // Coordinator->BReg binding points at the dedicated guardian-coordinator identity and connection.
  assert.deepEqual(dev.bindings, {
    coordinatorBregClient: { connection: 'civil-register', identity: 'guardian-coordinator' },
  })
  const bregConn = runtime.connections[dev.bindings.coordinatorBregClient.connection]
  assert.equal(Object.hasOwn(bregConn.authorization, 'taskAuthority'), false)
  assert.equal(bregConn.authorization.clientId, dev.people['guardian-coordinator'].client)
  assert.deepEqual(register.accessProfiles['guardian-coordinator'].requesterClients, [dev.people['guardian-coordinator'].client])

  // Browser preview exposes only guardian with the parties list GET and no direct Coordinator route.
  assert.deepEqual(dev.preview, {
    page: '/',
    actors: { guardian: { breg: { get: ['/v1/acting-for/parties'] } } },
  })
  assert.deepEqual(Object.keys(dev.preview.actors), ['guardian'])
  assert.equal(Object.hasOwn(dev.preview.actors.guardian, 'coordinator'), false)
})

async function actionContractFixture(t) {
  const scratch = await mkdtemp(join(tmpdir(), 'guardian-actions-'))
  t.after(() => rm(scratch, { recursive: true, force: true }))
  const project = await stage(t, join(scratch, 'guardian'))
  const contractFile = join(project, 'coordinator', 'generated', 'action-contracts.json')
  const seedStale = async () => {
    await mkdir(dirname(contractFile), { recursive: true })
    await writeFile(contractFile, JSON.stringify({ stale: true }))
  }
  const readContract = async () => JSON.parse(await readFile(contractFile, 'utf8'))
  const assertNoContract = () => assert.rejects(stat(contractFile), { code: 'ENOENT' })
  return { scratch, project, contractFile, seedStale, readContract, assertNoContract }
}

test('generateGuardianActionContract copies only action-contracts.json from a fresh scratch output outside the project', async t => {
  const { scratch, project, readContract } = await actionContractFixture(t)
  assert.deepEqual((await readdir(join(project, 'coordinator'))).sort(), ['runtime.yaml', 'workflow.yaml'])

  const bregctl = '/fixture/bregctl-source'
  const env = { RSTACK_BREGCTL_BIN: bregctl }
  const outputs = []
  let revision = 'sha256:' + '1'.repeat(64)
  const fakeRun = t.mock.fn(async (program, args, options) => {
    assert.equal(program, bregctl)
    assert.equal(options?.env, env)
    assert.equal(args.length, 5)
    assert.deepEqual(args.slice(0, 4), ['generate', 'actions', join(project, 'registry'), '--output'])
    const outputDir = args[4]
    outputs.push(outputDir)
    // Output must be a fresh, non-existent path inside owned scratch and outside the staged project.
    const fromScratch = relative(scratch, outputDir)
    assert.ok(fromScratch && !fromScratch.startsWith('..') && !fromScratch.startsWith(sep))
    const fromProject = relative(project, outputDir)
    assert.ok(fromProject.startsWith('..' + sep))
    assert.ok((await stat(dirname(outputDir))).isDirectory())
    await assert.rejects(stat(outputDir), { code: 'ENOENT' })

    await mkdir(join(outputDir, 'generated', 'action-schemas'), { recursive: true })
    await writeFile(
      join(outputDir, 'generated', 'action-contracts.json'),
      JSON.stringify({ registryRevision: revision, actions: [{ id: 'propose-enrolment' }] }),
    )
    await writeFile(join(outputDir, 'generated', 'action-contracts.schema.json'), '{"type":"object"}')
    await writeFile(join(outputDir, 'generated', 'action-schemas', 'propose-enrolment.json'), '{"type":"object"}')
    return { stdout: '', stderr: '', code: 0 }
  })

  await generateGuardianActionContract(bregctl, env, project, scratch, fakeRun)
  assert.equal(fakeRun.mock.calls.length, 1)
  assert.deepEqual(await readdir(join(project, 'coordinator', 'generated')), ['action-contracts.json'])
  assert.deepEqual(await readContract(), { registryRevision: revision, actions: [{ id: 'propose-enrolment' }] })
  assert.deepEqual(await readdir(scratch), ['guardian'])

  // A subsequent run generates into a fresh output path and replaces the dynamic contract bytes.
  revision = 'sha256:' + '2'.repeat(64)
  await generateGuardianActionContract(bregctl, env, project, scratch, fakeRun)
  assert.equal(fakeRun.mock.calls.length, 2)
  assert.notEqual(outputs[0], outputs[1])
  assert.deepEqual(await readContract(), { registryRevision: revision, actions: [{ id: 'propose-enrolment' }] })
  assert.deepEqual(await readdir(scratch), ['guardian'])
})

test('generateGuardianActionContract leaves no stale contract after failure and keeps errors bounded', async t => {
  const { scratch, project, seedStale, assertNoContract } = await actionContractFixture(t)

  // Real default command failure strips raw child output and clears any stale contract.
  const failingBregctl = join(scratch, 'failing-bregctl')
  await writeFile(failingBregctl, `#!/usr/bin/env bash
set -euo pipefail
printf '%s\\n' 'raw-stdout-secret-token'
printf '%s\\n' '/private/raw/stderr/path' >&2
exit 1
`, { mode: 0o700 })
  const runFailing = () => generateGuardianActionContract(failingBregctl, { PATH: process.env.PATH }, project, scratch)
  await seedStale()
  await assert.rejects(
    runFailing(),
    error => {
      assert.match(error.message, /generate failed \(1\)\./u)
      assert.doesNotMatch(error.message, /raw-stdout-secret-token|\/private\/raw\/stderr\/path/u)
      return true
    },
  )
  await assertNoContract()
  assert.deepEqual((await readdir(scratch)).sort(), ['failing-bregctl', 'guardian'])

  // Wrapping in guardianStep preserves the fixture setup error boundary.
  await seedStale()
  await assert.rejects(
    guardianStep('fixture setup', runFailing),
    { message: 'Guardian preview failed during fixture setup.' },
  )
  await assertNoContract()

  // Missing generated/action-contracts.json fails boundedly and leaves no stale contract.
  await seedStale()
  await assert.rejects(
    generateGuardianActionContract('/fixture/bregctl', {}, project, scratch, async (_program, args) => {
      await mkdir(join(args[4], 'generated'), { recursive: true })
      await writeFile(join(args[4], 'generated', 'action-contracts.schema.json'), '{}')
      return { stdout: '', stderr: '', code: 0 }
    }),
    error => {
      assert.doesNotMatch(error.message, new RegExp(scratch.replaceAll(/[.*+?^${}()|[\]\\]/gu, '\\$&')))
      return true
    },
  )
  await assertNoContract()
  assert.deepEqual((await readdir(scratch)).sort(), ['failing-bregctl', 'guardian'])

  // A scratch directory inside the staged project is refused without running bregctl.
  await seedStale()
  const unused = t.mock.fn(async () => { throw new Error('bregctl must not run inside project') })
  await assert.rejects(
    generateGuardianActionContract('/fixture/bregctl', {}, project, project, unused),
    /outside the staged project/u,
  )
  assert.equal(unused.mock.calls.length, 0)
  await assertNoContract()
})

test('generateGuardianActionContract propagates cleanup and lstat failures safely', async t => {
  const { scratch, project, contractFile, seedStale, assertNoContract } = await actionContractFixture(t)

  // A directory placed at destination after initial stale removal causes catch cleanup to propagate ERR_FS_EISDIR.
  const placeDirectoryThenFail = async () => {
    await mkdir(contractFile, { recursive: true })
    throw new Error('export failed')
  }
  const runCleanupFailure = () =>
    generateGuardianActionContract('/fixture/bregctl', {}, project, scratch, placeDirectoryThenFail)
  await seedStale()
  await assert.rejects(runCleanupFailure(), { code: 'ERR_FS_EISDIR' })
  assert.deepEqual(await readdir(scratch), ['guardian'])
  await rm(contractFile, { recursive: true, force: true })

  await seedStale()
  await assert.rejects(
    guardianStep('fixture setup', runCleanupFailure),
    { message: 'Guardian preview failed during fixture setup.' },
  )
  assert.deepEqual(await readdir(scratch), ['guardian'])
  await rm(contractFile, { recursive: true, force: true })

  // Non-ENOENT lstat errors propagate directly and remain bounded when wrapped in guardianStep.
  const writeFileAsGeneratedDir = async (_program, args) => {
    await mkdir(args[4], { recursive: true })
    await writeFile(join(args[4], 'generated'), 'not-a-directory')
    return { stdout: '', stderr: '', code: 0 }
  }
  const runLstatFailure = () =>
    generateGuardianActionContract('/fixture/bregctl', {}, project, scratch, writeFileAsGeneratedDir)
  await seedStale()
  await assert.rejects(runLstatFailure(), { code: 'ENOTDIR' })
  await assertNoContract()
  assert.deepEqual(await readdir(scratch), ['guardian'])

  await seedStale()
  await assert.rejects(
    guardianStep('fixture setup', runLstatFailure),
    { message: 'Guardian preview failed during fixture setup.' },
  )
  await assertNoContract()
  assert.deepEqual(await readdir(scratch), ['guardian'])
})

async function stagedHandler(t, name) {
  const project = await stage(t)
  // Load the staged handler with the source client in place of the installed package and generated binding.
  const hooks = registerHooks({
    resolve(specifier, context, next) {
      if (specifier === '../../generated/server.js') {
        return { shortCircuit: true, url: 'data:text/javascript,export const defineFunction = (name, handler) => ({ name, handler })' }
      }
      if (specifier === '@registrystack/client/core') {
        return { shortCircuit: true, url: new URL('../../../clients/typescript/core.ts', import.meta.url).href }
      }
      return next(specifier, context)
    },
  })
  t.after(() => hooks.deregister())
  const { default: registered } = await import(join(project, 'functions', name, 'index.ts'))
  assert.equal(registered.name, name)
  return registered.handler
}

async function stagedRead(t) {
  const read = await stagedHandler(t, 'read-document')
  const request = new Request('https://preview.example/api/functions/read-document?documentId=' + documentId)
  return call => read(request, fakeContext('read-document', { asCaller: { documents: { call } } }))
}

test('the page reads one document as the caller and passes through only 404 resource.not-found', async t => {
  const invoke = await stagedRead(t)
  const call = t.mock.fn(async () => ({ data: { id: documentId, party, label: 'Synthetic document' } }))
  const success = await invoke(call)
  assert.equal(success.status, 200)
  assert.deepEqual(await success.json(), { id: documentId, party })
  assert.deepEqual(call.mock.calls.map(entry => entry.arguments), [['readDocument', { path: { documentId } }]])

  const refusal = (status, code) => new RegistryError({ kind: 'refused', reason: 'status', status, problem: { code } })
  const missing = await invoke(async () => { throw refusal(404, 'resource.not-found') })
  assert.equal(missing.status, 404)
  assert.deepEqual(await missing.json(), { code: 'resource.not-found' })
  for (const error of [
    refusal(404, 'other'), refusal(401, 'resource.not-found'), refusal(403, 'resource.not-found'),
    refusal(503, 'resource.not-found'), new Error('timeout'),
  ]) {
    await assert.rejects(invoke(async () => { throw error }), caught => caught === error)
  }
})

const procedureWorkflow = 'guardian-procedure'
const procedureRevision = 'sha256:' + 'b'.repeat(64)
const otherRevision = 'sha256:' + 'd'.repeat(64)
const procedureRunId = '00000000-0000-4000-8000-000000000004'
const otherRunId = '00000000-0000-4000-8000-000000000005'
const proposalRunId = '00000000-0000-4000-8000-000000000006'
const operationRevision = 'sha256:' + 'e'.repeat(64)
const completionRevision = 'sha256:' + 'f'.repeat(64)
const sendAfter = '2026-12-20T12:00:00Z'
const procedureCallKey = 'start-procedure-key-1'
const machineCaller = {
  kind: 'service', via: 'machine', role: 'procedure-starter',
  clientId: 'guardian-for-child-functions-caller-procedure-starter',
}
const procedureOutput = {
  runId: procedureRunId, workflow: procedureWorkflow, workflowRevision: procedureRevision, state: 'finished',
}
const runningProcedureOutput = { ...procedureOutput, state: 'running' }
const runningProposalOutput = { ...runningProcedureOutput, runId: proposalRunId }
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
const startBody = () => ({ workflow: procedureWorkflow, workflowRevision: procedureRevision, input: { personId: party, sendAfter } })

function procedureRequest({
  method = 'POST', query = '', idempotencyKey = procedureCallKey,
  body = { personId: party, sendAfter }, headers = {},
} = {}) {
  const requestHeaders = new Headers(headers)
  if (idempotencyKey !== null) requestHeaders.set('Idempotency-Key', idempotencyKey)
  const payload = method === 'GET' || method === 'HEAD' || body === undefined
    ? undefined
    : (typeof body === 'string' ? body : JSON.stringify(body))
  if (payload !== undefined && !requestHeaders.has('Content-Type')) requestHeaders.set('Content-Type', 'application/json')
  return new Request('https://preview.example/api/functions/start-procedure' + query, {
    method, headers: requestHeaders, body: payload,
  })
}

const procedureContext = (call, overrides = {}) =>
  fakeContext('start-procedure', { callKey: procedureCallKey, ...overrides, asService: { coordinator: { call } } })

const procedureContract = (overrides = {}) => ({
  workflow: procedureWorkflow, workflowRevision: procedureRevision,
  input: { type: 'object' }, outcomes: { completed: { type: 'object' } }, ...overrides,
})

const procedureStatus = (overrides = {}) => ({
  runId: procedureRunId, workflow: procedureWorkflow, workflowRevision: procedureRevision,
  bindingDigest: 'sha256:' + 'c'.repeat(64), step: 'wait-for-send', state: 'running',
  stepLabel: null, outcome: null, output: null, failureCode: null, failurePath: null,
  admittedAt: '2026-12-16T04:00:00Z', deadlineAt: '2026-12-21T04:00:00Z', nextDueAt: null,
  uncertain: false, restoreReviewRequired: false, cancelRequested: false, authoredCancelRequested: false,
  ...overrides,
})

const procedureStep = (step, overrides = {}) => ({
  step, state: 'delivered', generation: 1, attempt: 1,
  nextDueAt: null, leaseExpiresAt: null, commandPrepared: false,
  uncertain: false, receiptExpired: false, failureCode: null, failurePath: null,
  ...overrides,
})

const procedureInspection = ({ run = {}, steps = [], effects = [], waits = [], recovery = { retryAllowed: false, reason: 'not-recoverable' } } = {}) => ({
  run: procedureStatus(run),
  steps,
  effects,
  waits,
  recovery,
})

const waitingProcedureInspection = (dueAt, overrides = {}) => procedureInspection({
  run: { step: 'wait-for-send', state: 'running', nextDueAt: dueAt, ...overrides.run },
  steps: overrides.steps ?? [procedureStep('wait-for-send', { state: 'pending', attempt: 0, nextDueAt: dueAt })],
  effects: overrides.effects ?? [],
  waits: overrides.waits ?? [],
})

const refusedSteps = (readPerson = {}) => [
  procedureStep('wait-for-send'),
  procedureStep('read-person', readPerson),
  procedureStep('read-refused'),
]

const refusedProcedureInspection = (overrides = {}) => procedureInspection({
  run: {
    step: 'read-refused', state: 'finished', outcome: 'mandate-not-held',
    output: { refusalCode: 'mandate-not-held' }, nextDueAt: null, ...overrides.run,
  },
  steps: overrides.steps ?? refusedSteps(),
  effects: overrides.effects ?? [],
  waits: overrides.waits ?? [],
})

const proposalDeliveredPrefix = () => [
  procedureStep('wait-for-send'),
  procedureStep('read-person'),
  procedureStep('submit-enrolment', { commandPrepared: true }),
]

const proposalSteps = (awaitStep = {}) => [
  ...proposalDeliveredPrefix(),
  procedureStep('await-proposal', awaitStep),
]

const acceptedSubmitEffect = (overrides = {}) => ({
  step: 'submit-enrolment',
  operation: { ...submitProposalOperation },
  operationRevision,
  state: 'accepted',
  ...overrides,
})

const proposalLastObservation = (observedAt, overrides = {}) => ({
  state: 'submitted',
  turn: 'official',
  submissionVersion: 1,
  observedAt,
  stateSince: observedAt,
  ...overrides,
})

const proposalWaitStatus = (baseMs, overrides = {}) => {
  const observedAt = new Date(baseMs).toISOString()
  const wait = {
    step: 'await-proposal',
    acceptedStep: 'submit-enrolment',
    completion: 'proposal',
    completionRevision,
    timeoutAt: new Date(baseMs + 86_400_000).toISOString(),
    nextObservationAt: new Date(baseMs + 900_000).toISOString(),
    notBefore: new Date(baseMs + 30_000).toISOString(),
    minimumIntervalSeconds: 30,
    observations: 1,
    observationLimit: 2881,
    lastObservation: proposalLastObservation(observedAt),
    ...overrides,
  }
  if (wait.lastObservation === undefined) delete wait.lastObservation
  return wait
}

const defaultProposalBaseMs = Date.parse('2026-12-16T06:00:00.123Z')
const proposalIso = (offsetMs, baseMs = defaultProposalBaseMs) => new Date(baseMs + offsetMs).toISOString()

const observedProposalInspection = (baseMs = defaultProposalBaseMs, overrides = {}) => {
  const wait = proposalWaitStatus(baseMs, overrides.wait)
  return procedureInspection({
    run: {
      runId: proposalRunId,
      step: 'await-proposal',
      state: 'running',
      nextDueAt: wait.nextObservationAt,
      ...overrides.run,
    },
    steps: overrides.steps ?? proposalSteps({
      state: 'pending', generation: 2, attempt: 0, nextDueAt: wait.nextObservationAt,
      ...overrides.awaitStep,
    }),
    effects: overrides.effects ?? [acceptedSubmitEffect()],
    waits: overrides.waits ?? [wait],
  })
}

const unobservedProposalInspection = (nextDueAt = sendAfter, baseMs = defaultProposalBaseMs) => observedProposalInspection(baseMs, {
  awaitStep: { state: 'pending', generation: 1, attempt: 0 },
  wait: { observations: 0, nextObservationAt: nextDueAt, lastObservation: undefined },
})

const proposalCheckNowResult = (baseMs = defaultProposalBaseMs, overrides = {}) => ({
  runId: proposalRunId,
  step: 'await-proposal',
  nextObservationAt: new Date(baseMs + 60_000).toISOString(),
  observations: 1,
  observationLimit: 2881,
  ...overrides,
})

const heldProposalInspection = (baseMs = defaultProposalBaseMs, overrides = {}) => observedProposalInspection(baseMs, {
  run: {
    state: 'attention',
    failureCode: 'mandate-not-held',
    nextDueAt: null,
    ...overrides.run,
  },
  steps: overrides.steps,
  awaitStep: {
    state: 'dead-lettered', generation: 2, attempt: 1, nextDueAt: null, failureCode: 'mandate-not-held',
    ...overrides.awaitStep,
  },
  effects: overrides.effects,
  waits: overrides.waits,
  wait: {
    nextObservationAt: null,
    notBefore: new Date(baseMs + 90_000).toISOString(),
    observations: 2,
    ...overrides.wait,
  },
})

const resumedProposalInspection = (baseMs = defaultProposalBaseMs, overrides = {}) => {
  const resumedAtMs = baseMs + 91_000
  const nextObservationAt = new Date(resumedAtMs + 900_000).toISOString()
  return observedProposalInspection(baseMs, {
    run: {
      nextDueAt: nextObservationAt,
      ...overrides.run,
    },
    steps: overrides.steps,
    awaitStep: {
      state: 'pending', generation: 5, attempt: 0, nextDueAt: nextObservationAt,
      ...overrides.awaitStep,
    },
    effects: overrides.effects,
    waits: overrides.waits,
    wait: {
      nextObservationAt,
      notBefore: new Date(resumedAtMs + 30_000).toISOString(),
      observations: 3,
      lastObservation: proposalLastObservation(new Date(resumedAtMs).toISOString(), {
        stateSince: new Date(baseMs).toISOString(),
      }),
      ...overrides.wait,
    },
  })
}

const appliedProposalInspection = (baseMs = defaultProposalBaseMs) => observedProposalInspection(baseMs, {
  run: { state: 'finished', step: 'applied', outcome: 'applied', failureCode: null, nextDueAt: null },
  steps: [
    ...proposalDeliveredPrefix(),
    procedureStep('await-proposal'),
    procedureStep('proposal-outcome'),
    procedureStep('applied'),
  ],
  waits: [],
})

const submitRefusedProposalInspection = () => refusedProcedureInspection({
  run: { runId: proposalRunId, step: 'submit-refused' },
  steps: [
    procedureStep('wait-for-send'),
    procedureStep('read-person'),
    procedureStep('submit-enrolment'),
    procedureStep('submit-refused'),
  ],
  effects: [acceptedSubmitEffect()],
})

function coordinatorCall(answers = {}) {
  const replies = {
    workflowContract: procedureContract(),
    startRun: procedureStatus(),
    runStatus: procedureStatus(),
    ...answers,
  }
  return async operation => {
    if (!Object.hasOwn(replies, operation)) throw new Error('Unexpected Coordinator operation: ' + operation)
    const reply = replies[operation]
    if (reply instanceof Error) throw reply
    return { data: reply }
  }
}

function coordinatorProblem(status, code, overrides = {}) {
  const [group, detail] = code.split('.')
  const { headers = { 'Content-Type': 'application/problem+json' }, ...body } = overrides
  return Response.json({
    type: `https://id.registrystack.org/problems/registry-coordinator/${group}/${detail}`,
    title: 'Refused', status, detail: 'Coordinator refused the call.', code, traceId: 'trace-fixture-1',
    ...body,
  }, { status, headers })
}

function coordinatorTransport(routes = {}) {
  const requests = []
  const answers = { ['GET /v1/workflows/' + procedureWorkflow]: () => Response.json(procedureContract()), ...routes }
  const client = new Coordinator(new Transport({
    baseUrl: 'https://coordinator.example',
    token: () => 'fixture-service-token',
    fetch: async (input, init) => {
      const request = new Request(input, init)
      const url = new URL(request.url)
      const path = url.pathname + url.search
      const body = request.method === 'POST' ? await request.json() : undefined
      requests.push({ method: request.method, path, headers: request.headers, body })
      const answer = answers[`${request.method} ${path}`]
      if (!answer) throw new Error(`Unexpected HTTP request ${request.method} ${path}`)
      return typeof answer === 'function' ? answer() : answer
    },
  }))
  return { call: client.call.bind(client), requests }
}

test('start-procedure starts and reads back guardian-procedure via asService.coordinator with pinned idempotency and minimal output', async t => {
  const start = await stagedHandler(t, 'start-procedure')
  const call = t.mock.fn(coordinatorCall({
    runStatus: procedureStatus({
      state: 'finished', outcome: 'completed', output: { secretPayload: 'do-not-expose', personId: party },
    }),
  }))
  const ctx = procedureContext(call)
  const expectedKey = ctx.idempotencyKey('start-procedure')
  assert.match(expectedKey, /^[0-9a-f]{64}$/u)

  // Query runId and caller-supplied actor/party headers must be ignored and never forwarded.
  const response = await start(procedureRequest({
    query: '?runId=' + otherRunId,
    headers: { 'Registry-Acting-For': otherRunId, 'Registry-Acting-For-Actor': 'forged-actor' },
  }), ctx)
  assert.equal(response.status, 200)
  assert.deepEqual(await response.json(), procedureOutput)
  assert.deepEqual(call.mock.calls.map(entry => entry.arguments), [
    ['workflowContract', { path: { workflowId: procedureWorkflow } }],
    ['startRun', { idempotencyKey: expectedKey, body: startBody() }],
    ['runStatus', { path: { runId: procedureRunId } }],
  ])

  // Retrying with the same call key replays the same derived idempotency key and response.
  await expectRetrySafe(start, procedureRequest(), ctx)
  const startKeys = call.mock.calls
    .filter(entry => entry.arguments[0] === 'startRun')
    .map(entry => entry.arguments[1].idempotencyKey)
  assert.deepEqual(startKeys, [expectedKey, expectedKey, expectedKey])

  // A different call key derives a distinct idempotency key.
  const secondCtx = procedureContext(call, { callKey: 'start-procedure-key-2' })
  const second = await start(procedureRequest({ idempotencyKey: 'start-procedure-key-2' }), secondCtx)
  assert.equal(second.status, 200)
  const secondKey = call.mock.calls.at(-2).arguments[1].idempotencyKey
  assert.equal(secondKey, secondCtx.idempotencyKey('start-procedure'))
  assert.notEqual(secondKey, expectedKey)
})

test('start-procedure works through the generated Coordinator client without actor headers or payload leaks', async t => {
  const start = await stagedHandler(t, 'start-procedure')
  const { call, requests } = coordinatorTransport({
    'POST /v1/runs': Response.json(procedureStatus()),
    ['GET /v1/runs/' + procedureRunId]: Response.json(procedureStatus({
      state: 'finished', outcome: 'completed', output: { privateDetail: 'must-not-leave-handler' },
    })),
  })
  const ctx = procedureContext(call)
  const response = await start(procedureRequest(), ctx)
  assert.equal(response.status, 200)
  assert.deepEqual(await response.json(), procedureOutput)
  assert.deepEqual(requests.map(entry => [entry.method, entry.path]), [
    ['GET', '/v1/workflows/' + procedureWorkflow],
    ['POST', '/v1/runs'],
    ['GET', '/v1/runs/' + procedureRunId],
  ])
  assert.equal(requests[1].headers.get('idempotency-key'), ctx.idempotencyKey('start-procedure'))
  assert.deepEqual(requests[1].body, startBody())
  for (const request of requests) {
    for (const header of ['registry-acting-for', 'registry-acting-for-actor', 'registry-call-context']) {
      assert.equal(request.headers.get(header), null)
    }
  }
})

test('start-procedure handles only confirmed typed 400 call-context.required on machine start', async t => {
  const start = await stagedHandler(t, 'start-procedure')
  const machineContext = call => procedureContext(call, { caller: machineCaller })

  // Real generated Coordinator client validating 400 call-context.required on POST /v1/runs.
  const { call, requests } = coordinatorTransport({ 'POST /v1/runs': coordinatorProblem(400, 'call-context.required') })
  const machineCtx = machineContext(call)
  const refused = await start(procedureRequest(), machineCtx)
  assert.equal(refused.status, 400)
  assert.deepEqual(await refused.json(), { code: 'call-context.required' })
  assert.deepEqual(requests.map(entry => [entry.method, entry.path]), [
    ['GET', '/v1/workflows/' + procedureWorkflow],
    ['POST', '/v1/runs'],
  ])
  assert.equal(requests[1].headers.get('idempotency-key'), machineCtx.idempotencyKey('start-procedure'))
  assert.deepEqual(requests[1].body, startBody())

  // Generic or other 400 responses from Coordinator must never be treated as a call-context.required refusal.
  for (const [label, answer] of [
    ['plain text 400', new Response('bad request', { status: 400 })],
    ['untyped json 400', Response.json({ code: 'call-context.required' }, { status: 400 })],
    ...['request.invalid', 'input.invalid', 'call-context.invalid', 'other.problem']
      .map(code => ['400 ' + code, coordinatorProblem(400, code)]),
  ]) {
    const fixture = coordinatorTransport({ 'POST /v1/runs': answer })
    await assert.rejects(
      start(procedureRequest(), machineContext(fixture.call)),
      error => error instanceof RegistryError && error.status === 400,
      label,
    )
  }

  // Direct RegistryError edge cases: only confirmed refused status 400 call-context.required on startRun.
  const callContextError = (overrides = {}) => new RegistryError({
    kind: 'refused', reason: 'status', status: 400,
    problem: { code: 'call-context.required' }, outcomeUnknown: false, ...overrides,
  })
  for (const error of [
    callContextError({ problem: {} }), callContextError({ problem: { code: 'request.invalid' } }),
    callContextError({ kind: 'unexpected' }), callContextError({ reason: 'schema' }),
    callContextError({ outcomeUnknown: true }), callContextError({ raisedByClient: true }),
    ...[401, 403, 404, 409, 503].map(status => callContextError({ status })),
    new Error('timeout'),
  ]) {
    await assert.rejects(
      start(procedureRequest(), machineContext(coordinatorCall({ startRun: error }))),
      caught => caught === error,
    )
  }

  // call-context.required from workflowContract or runStatus is never swallowed as a start refusal.
  for (const failingOp of ['workflowContract', 'runStatus']) {
    const error = callContextError()
    await assert.rejects(
      start(procedureRequest(), machineContext(coordinatorCall({ [failingOp]: error }))),
      caught => caught === error,
    )
  }
})

test('start-procedure refuses invalid callers, methods, inputs and mismatched Coordinator responses', async t => {
  const start = await stagedHandler(t, 'start-procedure')
  const unused = t.mock.fn(async () => { throw new Error('Coordinator must not be called') })

  const publicResponse = await start(procedureRequest(), procedureContext(unused, { caller: { kind: 'public', via: 'public' } }))
  assert.equal(publicResponse.status, 403)

  const getResponse = await start(procedureRequest({ method: 'GET', query: '?runId=' + otherRunId }), procedureContext(unused))
  assert.equal(getResponse.status, 405)
  assert.equal(getResponse.headers.get('Allow'), 'POST')

  for (const [label, init] of [
    ['missing idempotency key', { idempotencyKey: null }],
    ['blank idempotency key', { idempotencyKey: '   ' }],
    ['invalid json', { body: '{invalid' }],
    ['array body', { body: [party, sendAfter] }],
    ['missing personId', { body: { sendAfter } }],
    ['missing sendAfter', { body: { personId: party } }],
    ['empty personId', { body: { personId: '', sendAfter } }],
    ['non-string sendAfter', { body: { personId: party, sendAfter: 123 } }],
    ['arbitrary runId in body', { body: { personId: party, sendAfter, runId: otherRunId } }],
    ['arbitrary workflow in body', { body: { personId: party, sendAfter, workflow: 'other' } }],
    ['party override in body', { body: { personId: party, sendAfter, party: otherRunId } }],
  ]) {
    const response = await start(procedureRequest(init), procedureContext(unused))
    assert.equal(response.status, 400, label)
    assert.equal(await response.text(), '', label)
  }
  assert.equal(unused.mock.calls.length, 0)

  for (const [label, answers] of [
    ['wrong contract workflow', { workflowContract: procedureContract({ workflow: 'other' }) }],
    ['invalid contract revision', { workflowContract: procedureContract({ workflowRevision: 'not-a-sha256' }) }],
    ['empty started runId', { startRun: procedureStatus({ runId: '' }) }],
    ['wrong started workflow', { startRun: procedureStatus({ workflow: 'other' }) }],
    ['wrong started revision', { startRun: procedureStatus({ workflowRevision: otherRevision }) }],
    ['mismatched status runId', { runStatus: procedureStatus({ runId: otherRunId }) }],
    ['mismatched status workflow', { runStatus: procedureStatus({ workflow: 'other' }) }],
    ['mismatched status revision', { runStatus: procedureStatus({ workflowRevision: otherRevision }) }],
    ['empty status state', { runStatus: procedureStatus({ state: '' }) }],
  ]) {
    await assert.rejects(start(procedureRequest(), procedureContext(coordinatorCall(answers))), Error, label)
  }
})

const party = '00000000-0000-4000-8000-000000000001'
const membership = '00000000-0000-4000-8000-000000000002'
const documentId = '00000000-0000-4000-8000-000000000003'
const register = 'urn:test:another-register'
const actingFor = { register, party }
const parties = [{ party: membership }, { party, recordType: 'person' }]
const missing = { code: 'resource.not-found' }
const runId = '0123456789abcdef0123456789abcdef'

async function journey(t, overrides = {}) {
  let now = overrides.now ?? defaultProposalBaseMs
  const setNow = value => { now = value }
  t.mock.method(Date, 'now', () => now)
  const project = await mkdtemp(join(tmpdir(), 'guardian-run-'))
  t.after(() => rm(project, { recursive: true }))
  const artifact = join(project, 'application-preview')
  await mkdir(artifact)
  await writeFile(join(artifact, 'manifest.json'), JSON.stringify(overrides.manifest ?? {}))
  const origin = port => 'http://127.0.0.1:' + port
  const report = {
    status: 'ready', run_id: runId, logs: join(project, 'logs'), application: origin(4100),
    signInAs: ['guardian'],
    products: { breg: origin(4101), documents: origin(4102), coordinator: origin(4103) },
    ...overrides.report,
  }
  const events = []
  async function dev(action, ...args) {
    events.push([action, ...args])
    if (action === 'start') return report
    if (action === 'stop') return
    const alias = args[2]
    if (overrides.tokens?.[alias]) return overrides.tokens[alias]
    const product = alias === 'procedure-operator' ? 'coordinator' : alias === 'reader' ? 'documents' : 'breg'
    const header = join(project, alias)
    await writeFile(header, 'Authorization: Bearer ' + alias + '\n', { mode: 0o600 })
    return { credentials: [{ product, header_file: header }] }
  }
  const page = {
    goto: async url => events.push(new URL(url).pathname),
    title: async () => 'Choose a test person',
    locator: selector => ({
      evaluateAll: async fn => fn([{ value: 'guardian' }]),
      allTextContents: async () => overrides.labels ?? ['guardian'],
      check: async () => events.push(selector),
    }),
    waitForURL: async predicate => assert.ok(predicate(new URL(report.application))),
    getByRole: () => ({ click: async () => events.push('sign in') }),
    context: () => ({ request: { get: async () => ({
      status: () => 200,
      json: async () => ({ signIn: 'preview', actingFor: null, claims: {
        rstack_dev_actor: 'guardian', sub: overrides.subject ?? 'synthetic-guardian', email: 'guardian@example.invalid',
      } }),
    }) } }),
    evaluate: (fn, input) => fn(input),
    close: async () => events.push('close'),
  }
  let pageCreated = false
  const browser = { newPage: async () => { pageCreated = true; return page } }
  const requests = []
  const requestsByEvent = Object.create(null)
  const machineCalls = []
  const counts = Object.create(null)
  let stage = 'setup'
  let proposalSendAfter = sendAfter
  let procedureSendAfter = sendAfter
  const defaults = {
    personCreate: () => Response.json({ data: { recordId: party } }, { status: 201 }),
    guardianshipCreate: () => Response.json({ data: { recordId: membership } }, { status: 201, headers: { ETag: '"revision"' } }),
    documentReserve: () => Response.json({ document: { id: documentId, party } }, { status: 201 }),
    runsBeforeMachine: () => Response.json({ runs: [] }),
    runsAfterMachine: () => Response.json({ runs: [] }),
    partiesList: () => Response.json({ register, parties, pageInfo: { hasMore: false, nextCursor: null } }),
    partyChoice: () => new Response(null, { status: 204 }),
    choiceConfirm: () => Response.json({ actingFor }),
    firstRead: () => Response.json({ id: documentId, party }),
    proposalStart: () => Response.json(runningProposalOutput),
    proposalChoice: () => Response.json({ actingFor }),
    proposalInspect: () => Response.json(observedProposalInspection()),
    procedureStart: () => Response.json(runningProcedureOutput),
    procedureChoice: () => Response.json({ actingFor }),
    procedureTimer: () => Response.json(waitingProcedureInspection(procedureSendAfter)),
    revoke: () => Response.json({ data: { recordId: membership } }, { headers: { ETag: '"revision-revoked"' } }),
    revokedRead: () => Response.json(missing, { status: 404 }),
    revokedChoice: () => Response.json({ actingFor }),
    procedureRefusal: () => Response.json(refusedProcedureInspection()),
    proposalCheck: () => Response.json(proposalCheckNowResult()),
    proposalHeld: () => Response.json(heldProposalInspection()),
    proposalRecheck: () => coordinatorProblem(409, 'check.not-waiting'),
    restore: () => Response.json({ data: { recordId: membership } }, { headers: { ETag: '"revision-restored"' } }),
    proposalRetry: () => Response.json({ runId: proposalRunId, status: 'retry-scheduled' }),
    proposalResumed: () => Response.json(resumedProposalInspection()),
    resumedChoice: () => Response.json({ actingFor }),
    clear: () => new Response(null, { status: 204 }),
  }
  const classify = (method, pathname) => {
    if (method === 'DELETE' && pathname === '/session/acting-for') return 'clear'
    if (method === 'POST' && pathname === '/v1/records/persons') return 'personCreate'
    if (method === 'POST' && pathname === '/v1/records/guardianships') return 'guardianshipCreate'
    if (method === 'PATCH' && pathname.startsWith('/v1/records/guardianships/')) {
      if ((counts.revoke ?? 0) === 0) {
        stage = 'revoked'
        return 'revoke'
      }
      if (stage === 'proposal-checked') {
        stage = 'restored'
        return 'restore'
      }
    }
    if (method === 'POST' && pathname === '/v1/documents') return 'documentReserve'
    if (method === 'GET' && pathname === '/v1/runs') {
      return machineCalls.length === 0 ? 'runsBeforeMachine' : 'runsAfterMachine'
    }
    if (method === 'GET' && pathname === '/registry/civil-register/v1/acting-for/parties') return 'partiesList'
    if (method === 'PUT' && pathname === '/session/acting-for') {
      stage = 'chosen'
      return 'partyChoice'
    }
    if (method === 'GET' && pathname === '/api/functions/read-document') {
      return stage === 'revoked' ? 'revokedRead' : 'firstRead'
    }
    if (method === 'POST' && pathname === '/api/functions/start-procedure') {
      if ((counts.proposalStart ?? 0) === 0) {
        stage = 'proposal'
        return 'proposalStart'
      }
      stage = 'procedure'
      return 'procedureStart'
    }
    if (method === 'GET' && pathname === '/session/me') {
      if (stage === 'chosen') return 'choiceConfirm'
      if (stage === 'proposal') return 'proposalChoice'
      if (stage === 'procedure') return 'procedureChoice'
      if (stage === 'revoked') return 'revokedChoice'
      if (stage === 'proposal-retried') return 'resumedChoice'
    }
    if (method === 'POST' && /^\/v1\/runs\/[^/]+\/check$/u.test(pathname)) {
      if (stage === 'revoked') {
        stage = 'proposal-checked'
        return 'proposalCheck'
      }
      if (stage === 'proposal-checked') return 'proposalRecheck'
    }
    if (method === 'POST' && /^\/v1\/runs\/[^/]+\/retry-same$/u.test(pathname)) {
      if (stage === 'restored') {
        stage = 'proposal-retried'
        return 'proposalRetry'
      }
    }
    if (method === 'GET' && /^\/v1\/runs\/[^/]+\/inspect$/u.test(pathname)) {
      if (stage === 'proposal') return 'proposalInspect'
      if (stage === 'procedure') return 'procedureTimer'
      if (stage === 'revoked') return 'procedureRefusal'
      if (stage === 'proposal-checked') return 'proposalHeld'
      if (stage === 'proposal-retried') return 'proposalResumed'
    }
    throw new Error(`Unexpected fixture request ${method} ${pathname} during ${stage}`)
  }
  t.mock.method(globalThis, 'fetch', async (path, init) => {
    const request = new Request(new URL(path, report.application), init)
    const url = new URL(request.url)
    events.push([request.method, url.port, url.pathname + url.search])
    const event = classify(request.method, url.pathname)
    const call = counts[event] ?? 0
    counts[event] = call + 1
    if (event === 'proposalStart' || event === 'procedureStart') {
      const started = await request.clone().json().catch(() => null)
      if (typeof started?.sendAfter === 'string') {
        if (event === 'proposalStart') proposalSendAfter = started.sendAfter
        else procedureSendAfter = started.sendAfter
      }
    }
    requests.push(request)
    ;(requestsByEvent[event] ??= []).push(request)
    const context = { event, call, request, proposalSendAfter, procedureSendAfter, now: () => now, setNow }
    // A failed confirmation, read, proposal observation, procedure start, timer check, revocation or refusal still clears the choice.
    const override = event === 'clear'
      ? overrides.clear ?? overrides.on?.clear
      : overrides.on?.[event]
    const answer = override !== undefined ? override : defaults[event]
    if (answer instanceof Error) throw answer
    if (Array.isArray(answer)) {
      const entry = answer[Math.min(call, answer.length - 1)]
      if (entry instanceof Error) throw entry
      return typeof entry === 'function' ? entry(context) : entry
    }
    return typeof answer === 'function' ? answer(context) : answer
  })
  const start = async () => ({ code: 0, stdout: JSON.stringify(await dev('start', project, '--ttl', '5m')) })
  const callMachine = overrides.callMachine ?? (async request => {
    events.push(['function', request.name, request.role])
    machineCalls.push(request)
    if (overrides.machine instanceof Error) throw overrides.machine
    return overrides.machine ?? { code: 1, stdout: JSON.stringify({ code: 'call-context.required' }), stderr: '' }
  })
  const run = () => browserGuardianProbe(browser, start, dev, callMachine, async ms => {
    events.push(ms)
    if (overrides.onWait) overrides.onWait(ms, { now: () => now, setNow })
    else now += ms
  })
  return { run, project, events, requests, requestsByEvent, machineCalls, pageCreated: () => pageCreated }
}

const failedStart = { status: 'ready', run_id: runId, scenarios: [{ result: 'passed' }, { result: 'failed' }] }

async function rejectedStart(t, stdout, code = 1) {
  const script = `
    const args = process.argv.slice(1)
    if (args.join(' ') !== 'dev start fixture --ttl 5m --format json') process.exit(2)
    process.stdout.write(process.env.REPORT)
    process.stderr.write('unexpected raw diagnostic')
    process.exitCode = ${code}
  `
  const start = () => startGuardian(process.execPath, ['-e', script], { REPORT: stdout }, 'fixture')
  const dev = t.mock.fn()
  await assert.rejects(browserGuardianProbe(null, start, dev), { message: 'Guardian preview failed during startup.' })
  return dev.mock.calls.map(call => call.arguments)
}

test('a failed startup scenario leaves a ready guardian run to clean before registration', async t => {
  assert.deepEqual(await rejectedStart(t, JSON.stringify(failedStart)), [['stop', runId, '--clean']])
})

test('a refused or unreadable guardian start gives no run to stop', async t => {
  for (const stdout of [
    JSON.stringify({ run_id: runId, error: { message: 'unexpected raw diagnostic' } }),
    JSON.stringify({ ...failedStart, status: 'stopping' }),
    JSON.stringify({ ...failedStart, run_id: '../another-run' }),
    JSON.stringify({ ...failedStart, scenarios: [] }),
    '{invalid', '',
  ]) {
    assert.deepEqual(await rejectedStart(t, stdout), [])
  }
  assert.deepEqual(await rejectedStart(t, JSON.stringify(failedStart), 2), [])
})

test('the guardian chooses the registered child, reads, observes proposal, starts timed procedure, loses access after 60 seconds, holds proposal, restores mandate, retries same wait and clears the choice', async t => {
  const { run, project, events, requestsByEvent, machineCalls } = await journey(t)
  const before = Date.now()
  await run()
  const after = Date.now()
  const read = ['GET', '4100', '/api/functions/read-document?documentId=' + documentId]
  const startCall = ['POST', '4100', '/api/functions/start-procedure']
  const proposalInspect = ['GET', '4103', '/v1/runs/' + proposalRunId + '/inspect']
  const proposalCheckCall = ['POST', '4103', '/v1/runs/' + proposalRunId + '/check']
  const proposalRetryCall = ['POST', '4103', '/v1/runs/' + proposalRunId + '/retry-same']
  const procedureInspect = ['GET', '4103', '/v1/runs/' + procedureRunId + '/inspect']
  const guardianshipPatch = ['PATCH', '4101', '/v1/records/guardianships/' + membership + '?accessProfile=registrar']
  assert.deepEqual(events, [
    ['start', project, '--ttl', '5m'],
    ['token', runId, '--as', 'registrar'],
    ['POST', '4101', '/v1/records/persons?accessProfile=registrar'],
    ['POST', '4101', '/v1/records/guardianships?accessProfile=registrar'],
    ['token', runId, '--as', 'reader'],
    ['POST', '4102', '/v1/documents'],
    ['token', runId, '--as', 'procedure-operator'],
    ['GET', '4103', '/v1/runs'],
    ['function', 'start-procedure', 'procedure-starter'],
    ['GET', '4103', '/v1/runs'],
    '/session/sign-in', 'input[name="identity"][value="guardian"]', 'sign in',
    ['GET', '4100', '/registry/civil-register/v1/acting-for/parties'],
    ['PUT', '4100', '/session/acting-for'], ['GET', '4100', '/session/me'], read,
    startCall, ['GET', '4100', '/session/me'], proposalInspect,
    startCall, ['GET', '4100', '/session/me'], procedureInspect,
    guardianshipPatch,
    60_000, read, ['GET', '4100', '/session/me'], procedureInspect,
    proposalCheckCall, proposalInspect, proposalCheckCall,
    guardianshipPatch, proposalRetryCall, proposalInspect, ['GET', '4100', '/session/me'],
    ['DELETE', '4100', '/session/acting-for'],
    'close', ['stop', runId, '--clean'],
  ])
  const req = name => {
    assert.equal(requestsByEvent[name]?.length, 1, name)
    return requestsByEvent[name][0]
  }
  const person = req('personCreate')
  const grant = req('guardianshipCreate')
  const reserve = req('documentReserve')
  const runsBefore = req('runsBeforeMachine')
  const runsAfter = req('runsAfterMachine')
  const list = req('partiesList')
  const choice = req('partyChoice')
  const confirmation = req('choiceConfirm')
  const firstRead = req('firstRead')
  const proposalStart = req('proposalStart')
  const meAfterProposal = req('proposalChoice')
  const inspectProposal = req('proposalInspect')
  const pageStart = req('procedureStart')
  const meAfterStart = req('procedureChoice')
  const inspectBeforeRevoke = req('procedureTimer')
  const revoke = req('revoke')
  const refused = req('revokedRead')
  const me = req('revokedChoice')
  const inspectAfterWait = req('procedureRefusal')
  const checkProposal = req('proposalCheck')
  const inspectHeldProposal = req('proposalHeld')
  const recheckProposal = req('proposalRecheck')
  const restore = req('restore')
  const retryProposal = req('proposalRetry')
  const inspectResumedProposal = req('proposalResumed')
  const meAfterResume = req('resumedChoice')
  const clear = req('clear')
  assert.deepEqual((await person.json()).data, { fullName: 'Child One', birthDate: '2018-04-12' })
  const { data } = await grant.json()
  assert.equal(data.person, party)
  assert.equal(data.guardianPrincipal, 'synthetic-guardian')
  assert.equal(data.active, true)
  assert.ok(Date.parse(data.validFrom) <= Date.now() && Date.parse(data.validUntil) > Date.now())
  const body = await reserve.json()
  assert.equal(body.policyId, 'citizen-delivery')
  assert.equal(body.party, party)
  assert.deepEqual(body.custodian, { subject: 'starter-citizen' })
  assert.equal(body.mediaType, 'application/pdf')
  assert.ok(body.length > 0)
  assert.match(body.expectedDigest, /^sha256:[0-9a-f]{64}$/u)
  assert.equal(machineCalls.length, 1)
  assert.equal(machineCalls[0].name, 'start-procedure')
  assert.equal(machineCalls[0].role, 'procedure-starter')
  assert.match(machineCalls[0].key, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u)
  assert.deepEqual(Object.keys(machineCalls[0].body).sort(), ['personId', 'sendAfter'])
  assert.equal(machineCalls[0].body.personId, party)
  assert.match(machineCalls[0].body.sendAfter, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u)
  assert.ok(Date.parse(machineCalls[0].body.sendAfter) > before)
  for (const request of [
    runsBefore, runsAfter, inspectProposal, inspectBeforeRevoke, inspectAfterWait,
    checkProposal, inspectHeldProposal, recheckProposal, retryProposal, inspectResumedProposal,
  ]) {
    assert.equal(request.headers.get('Authorization'), 'Bearer procedure-operator')
    assert.equal(request.headers.get('Accept'), 'application/json')
    assert.equal(request.headers.has('Idempotency-Key'), false)
    assert.equal(request.headers.has('Registry-Client'), false)
  }
  for (const request of [checkProposal, recheckProposal]) {
    assert.equal(request.headers.get('Content-Type'), 'application/json')
    assert.deepEqual(await request.json(), { step: 'await-proposal' })
  }
  assert.equal(retryProposal.headers.get('Content-Type'), 'application/json')
  assert.deepEqual(await retryProposal.json(), { reasonCode: 'receiver-recovered' })
  assert.deepEqual(await choice.json(), actingFor)
  const keys = [machineCalls[0].key]
  for (const [startReq, expectedDelayMs] of [[proposalStart, 0], [pageStart, 45_000]]) {
    assert.equal(startReq.headers.get('Accept'), 'application/json')
    assert.equal(startReq.headers.get('Content-Type'), 'application/json')
    const key = startReq.headers.get('Idempotency-Key')
    assert.match(key ?? '', /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u)
    keys.push(key)
    for (const header of ['Registry-Acting-For', 'Registry-Acting-For-Actor', 'Registry-Call-Context']) {
      assert.equal(startReq.headers.has(header), false)
    }
    const startReqBody = await startReq.json()
    assert.deepEqual(Object.keys(startReqBody).sort(), ['personId', 'sendAfter'])
    assert.equal(startReqBody.personId, party)
    assert.match(startReqBody.sendAfter, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u)
    const sendAfterMs = Date.parse(startReqBody.sendAfter)
    assert.ok(sendAfterMs >= before + expectedDelayMs && sendAfterMs <= after + expectedDelayMs)
  }
  assert.equal(new Set(keys).size, 3)
  assert.equal(revoke.headers.get('If-Match'), '"revision"')
  assert.equal(revoke.headers.get('Content-Type'), 'application/json-patch+json')
  assert.deepEqual(await revoke.json(), [{ op: 'replace', path: '/data/active', value: false }])
  assert.equal(restore.headers.get('If-Match'), '"revision-revoked"')
  assert.equal(restore.headers.get('Content-Type'), 'application/json-patch+json')
  assert.deepEqual(await restore.json(), [{ op: 'replace', path: '/data/active', value: true }])
  const writerKeys = [person, grant, reserve, revoke, restore].map(request => request.headers.get('Idempotency-Key'))
  assert.equal(new Set(writerKeys).size, 5)
  for (const request of [person, grant, reserve, revoke, restore]) {
    assert.ok(request.headers.get('Authorization') === (request === reserve ? 'Bearer reader' : 'Bearer registrar'))
    assert.ok(request.headers.has('Idempotency-Key'))
  }
  for (const request of [
    list, choice, confirmation, firstRead, proposalStart, meAfterProposal, pageStart, meAfterStart,
    refused, me, meAfterResume, clear,
  ]) {
    assert.equal(request.headers.get('Registry-Client'), 'page')
    assert.ok(!request.headers.has('Authorization'))
  }
})

test('checkGuardianMachineRefusal returns an in-memory operator handle without exposing credentials', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'guardian-operator-'))
  t.after(() => rm(dir, { recursive: true, force: true }))
  const header = join(dir, 'operator')
  await writeFile(header, 'Authorization: Bearer secret-operator-token\n', { mode: 0o600 })
  t.mock.method(globalThis, 'fetch', async () => Response.json({ runs: [] }))
  const operator = await checkGuardianMachineRefusal(
    async () => ({ credentials: [{ product: 'coordinator', header_file: header }] }),
    { run_id: runId, products: { coordinator: 'http://127.0.0.1:4103' } },
    value => new URL(value),
    party,
    async () => ({ code: 1, stdout: JSON.stringify({ code: 'call-context.required' }), stderr: '' }),
  )
  assert.deepEqual(Object.keys(operator).sort(), ['checkWait', 'inspectRun', 'retrySame'])
  assert.equal(typeof operator.inspectRun, 'function')
  assert.equal(typeof operator.checkWait, 'function')
  assert.equal(typeof operator.retrySame, 'function')
  assert.equal(Object.isFrozen(operator), true)
  assert.doesNotMatch(JSON.stringify(operator), /secret-operator-token|Bearer/u)
})

test('the guardian probe polls boundedly through Proposal progression, timed refusal and held Proposal check with equivalent RFC 3339 timestamps', async t => {
  const fixedNow = Date.parse('2026-12-16T06:00:00.000Z')
  const proposalPolls = [
    procedureInspection({
      run: { runId: proposalRunId, step: 'wait-for-send', state: 'running', nextDueAt: '2026-12-16T06:00:00Z' },
      steps: [procedureStep('wait-for-send', { state: 'pending', attempt: 0, nextDueAt: '2026-12-16T06:00:00Z' })],
    }),
    procedureInspection({
      run: { runId: proposalRunId, step: 'read-person', state: 'running', nextDueAt: null },
      steps: [procedureStep('wait-for-send'), procedureStep('read-person', { state: 'leased', attempt: 1 })],
    }),
    procedureInspection({
      run: { runId: proposalRunId, step: 'submit-enrolment', state: 'running', nextDueAt: null },
      steps: [
        procedureStep('wait-for-send'),
        procedureStep('read-person'),
        procedureStep('submit-enrolment', { state: 'leased', attempt: 1, commandPrepared: true }),
      ],
      effects: [acceptedSubmitEffect()],
    }),
    unobservedProposalInspection('2026-12-16T06:00:00Z', fixedNow),
    // First observation read in flight: claim_observation already incremented observations to 1 while leased.
    observedProposalInspection(fixedNow, {
      awaitStep: { state: 'leased', generation: 1, attempt: 1 },
      wait: { observations: 1, nextObservationAt: null, lastObservation: undefined },
    }),
    // Chrono omits trailing .000 when milliseconds are zero.
    observedProposalInspection(fixedNow, {
      run: { nextDueAt: '2026-12-16T06:15:00Z' },
      steps: [
        procedureStep('await-proposal', { state: 'pending', generation: 2, attempt: 0, nextDueAt: '2026-12-16T06:15:00.000Z' }),
        procedureStep('read-person'),
        procedureStep('submit-enrolment', { commandPrepared: true }),
        procedureStep('wait-for-send'),
      ],
      wait: {
        nextObservationAt: '2026-12-16T06:15:00Z',
        lastObservation: proposalLastObservation('2026-12-16T06:00:00Z', { stateSince: '2026-12-16T06:00:00.000Z' }),
      },
    }),
  ]
  const proposalHoldPolls = [
    observedProposalInspection(fixedNow, {
      awaitStep: { nextDueAt: '2026-12-16T06:01:00.000Z' },
      wait: { nextObservationAt: '2026-12-16T06:01:00Z' },
    }),
    observedProposalInspection(fixedNow, {
      awaitStep: { state: 'leased', attempt: 1 },
      wait: { nextObservationAt: null, notBefore: '2026-12-16T06:01:30Z', observations: 2 },
    }),
    heldProposalInspection(fixedNow, {
      wait: {
        timeoutAt: '2026-12-17T06:00:00Z',
        notBefore: '2026-12-16T06:01:30Z',
        lastObservation: proposalLastObservation('2026-12-16T06:00:00.000Z', { stateSince: '2026-12-16T06:00:00Z' }),
      },
    }),
  ]
  const proposalResumePolls = [
    // Immediately after retry-same: gen 3 pending while run still reports attention before worker handles floor pause.
    heldProposalInspection(fixedNow, {
      run: { nextDueAt: '2026-12-16T06:01:02Z' },
      awaitStep: { state: 'pending', generation: 3, attempt: 0, nextDueAt: '2026-12-16T06:01:02.000Z' },
      wait: { nextObservationAt: '2026-12-16T06:01:02Z', notBefore: '2026-12-16T06:01:30Z' },
    }),
    // Worker leases gen 3 and hits the 30-second minimum observation floor without calling BReg.
    heldProposalInspection(fixedNow, {
      awaitStep: { state: 'leased', generation: 3 },
      wait: { notBefore: '2026-12-16T06:01:30Z' },
    }),
    // Floor pause re-arms gen 4 at notBefore and restores run state to running.
    observedProposalInspection(fixedNow, {
      awaitStep: { generation: 4, nextDueAt: '2026-12-16T06:01:30.000Z' },
      wait: { nextObservationAt: '2026-12-16T06:01:30Z', notBefore: '2026-12-16T06:01:30Z', observations: 2 },
    }),
    // At notBefore, gen 4 leases and reserves observation 3 before BReg answers.
    observedProposalInspection(fixedNow, {
      awaitStep: { state: 'leased', generation: 4, attempt: 1 },
      wait: { nextObservationAt: null, notBefore: '2026-12-16T06:02:01Z', observations: 3 },
    }),
    // Answered read advances observedAt while preserving stateSince, timeoutAt and observationLimit.
    resumedProposalInspection(fixedNow, {
      run: { nextDueAt: '2026-12-16T06:16:31Z' },
      steps: [
        procedureStep('await-proposal', { state: 'pending', generation: 5, attempt: 0, nextDueAt: '2026-12-16T06:16:31.000Z' }),
        procedureStep('read-person'),
        procedureStep('submit-enrolment', { commandPrepared: true }),
        procedureStep('wait-for-send'),
      ],
      wait: {
        timeoutAt: '2026-12-17T06:00:00Z',
        nextObservationAt: '2026-12-16T06:16:31Z',
        notBefore: '2026-12-16T06:02:01Z',
        lastObservation: proposalLastObservation('2026-12-16T06:01:31Z', { stateSince: '2026-12-16T06:00:00.000Z' }),
      },
    }),
  ]
  const { run, events } = await journey(t, {
    now: fixedNow,
    onWait: (ms, clock) => { if (ms === 60_000) clock.setNow(clock.now() + ms) },
    on: {
      proposalInspect: proposalPolls.map(body => () => Response.json(body)),
      procedureTimer: ({ procedureSendAfter }) =>
        Response.json(waitingProcedureInspection(procedureSendAfter.replace(/\.000Z$/u, 'Z'))),
      procedureRefusal: [
        () => Response.json(procedureInspection({
          run: { step: 'read-person', state: 'running', nextDueAt: null },
          steps: [
            procedureStep('wait-for-send'),
            procedureStep('read-person', { state: 'leased', attempt: 1 }),
          ],
        })),
        () => Response.json(refusedProcedureInspection({
          steps: [
            procedureStep('read-person'),
            procedureStep('read-refused'),
            procedureStep('wait-for-send'),
          ],
        })),
      ],
      proposalCheck: () => Response.json(proposalCheckNowResult(fixedNow, { nextObservationAt: null, observations: 2 })),
      proposalHeld: proposalHoldPolls.map(body => () => Response.json(body)),
      proposalResumed: proposalResumePolls.map(body => () => Response.json(body)),
    },
  })
  await run()
  const proposalInspect = ['GET', '4103', '/v1/runs/' + proposalRunId + '/inspect']
  const proposalCheckCall = ['POST', '4103', '/v1/runs/' + proposalRunId + '/check']
  const proposalRetryCall = ['POST', '4103', '/v1/runs/' + proposalRunId + '/retry-same']
  const procedureInspect = ['GET', '4103', '/v1/runs/' + procedureRunId + '/inspect']
  const guardianshipPatch = ['PATCH', '4101', '/v1/records/guardianships/' + membership + '?accessProfile=registrar']
  const firstProposalIndex = events.findIndex(event => Array.isArray(event) && event[2] === proposalInspect[2])
  assert.deepEqual(events.slice(firstProposalIndex, firstProposalIndex + 11), [
    proposalInspect, 250, proposalInspect, 250, proposalInspect, 250,
    proposalInspect, 250, proposalInspect, 250, proposalInspect,
  ])
  assert.deepEqual(events.slice(-26), [
    ['GET', '4100', '/session/me'], procedureInspect, 250, procedureInspect,
    proposalCheckCall, proposalInspect, 250, proposalInspect, 250, proposalInspect, proposalCheckCall,
    guardianshipPatch, proposalRetryCall,
    proposalInspect, 1_000, proposalInspect, 1_000, proposalInspect, 1_000, proposalInspect, 1_000, proposalInspect,
    ['GET', '4100', '/session/me'],
    ['DELETE', '4100', '/session/acting-for'], 'close', ['stop', runId, '--clean'],
  ])
})

test('the guardian probe accepts direct retry-same resume at generation 4 when already past the observation floor', async t => {
  const resumedAtMs = defaultProposalBaseMs + 90_000
  const nextObservationAt = new Date(resumedAtMs + 900_000).toISOString()
  const { run, requestsByEvent } = await journey(t, {
    on: {
      proposalResumed: [
        () => Response.json(heldProposalInspection(undefined, {
          awaitStep: { state: 'leased', generation: 3 },
          wait: { notBefore: new Date(resumedAtMs + 30_000).toISOString(), observations: 3 },
        })),
        () => Response.json(resumedProposalInspection(undefined, {
          run: { nextDueAt: nextObservationAt },
          awaitStep: { generation: 4, nextDueAt: nextObservationAt },
          wait: {
            nextObservationAt,
            notBefore: new Date(resumedAtMs + 30_000).toISOString(),
            lastObservation: proposalLastObservation(new Date(resumedAtMs).toISOString(), {
              stateSince: new Date(defaultProposalBaseMs).toISOString(),
            }),
          },
        })),
      ],
    },
  })
  await run()
  assert.equal(requestsByEvent.proposalResumed.length, 2)
})

test('the guardian probe accepts valid proposal progression at varied absolute dispatch generation offsets', async t => {
  const pausedOffset = 10
  const paused = await journey(t, {
    on: {
      proposalInspect: [
        () => Response.json(observedProposalInspection(undefined, {
          awaitStep: { state: 'pending', generation: 1 + pausedOffset, attempt: 0 },
          wait: { observations: 0, nextObservationAt: proposalIso(0), lastObservation: undefined },
        })),
        () => Response.json(observedProposalInspection(undefined, {
          awaitStep: { state: 'leased', generation: 1 + pausedOffset, attempt: 1 },
          wait: { observations: 1, nextObservationAt: null, lastObservation: undefined },
        })),
        () => Response.json(observedProposalInspection(undefined, {
          awaitStep: { generation: 2 + pausedOffset },
        })),
      ],
      proposalHeld: [
        () => Response.json(observedProposalInspection(undefined, {
          awaitStep: { generation: 2 + pausedOffset },
          wait: { nextObservationAt: proposalIso(60_000) },
        })),
        () => Response.json(observedProposalInspection(undefined, {
          awaitStep: { state: 'leased', generation: 2 + pausedOffset, attempt: 1 },
          wait: { nextObservationAt: null, notBefore: proposalIso(90_000), observations: 2 },
        })),
        () => Response.json(heldProposalInspection(undefined, {
          awaitStep: { generation: 2 + pausedOffset },
        })),
      ],
      proposalResumed: [
        () => Response.json(heldProposalInspection(undefined, {
          run: { nextDueAt: proposalIso(62_000) },
          awaitStep: { state: 'pending', generation: 3 + pausedOffset, attempt: 0, nextDueAt: proposalIso(62_000) },
          wait: { nextObservationAt: proposalIso(62_000) },
        })),
        () => Response.json(heldProposalInspection(undefined, {
          awaitStep: { state: 'leased', generation: 3 + pausedOffset },
        })),
        () => Response.json(observedProposalInspection(undefined, {
          awaitStep: { generation: 4 + pausedOffset, nextDueAt: proposalIso(90_000) },
          wait: { nextObservationAt: proposalIso(90_000), notBefore: proposalIso(90_000), observations: 2 },
        })),
        () => Response.json(observedProposalInspection(undefined, {
          awaitStep: { state: 'leased', generation: 4 + pausedOffset, attempt: 1 },
          wait: { nextObservationAt: null, notBefore: proposalIso(121_000), observations: 3 },
        })),
        () => Response.json(resumedProposalInspection(undefined, {
          awaitStep: { generation: 5 + pausedOffset },
        })),
      ],
    },
  })
  await paused.run()
  assert.equal(paused.requestsByEvent.proposalInspect.length, 3)
  assert.equal(paused.requestsByEvent.proposalHeld.length, 3)
  assert.equal(paused.requestsByEvent.proposalResumed.length, 5)

  const directOffset = 7
  const direct = await journey(t, {
    on: {
      proposalInspect: () => Response.json(observedProposalInspection(undefined, {
        awaitStep: { generation: 2 + directOffset },
      })),
      proposalHeld: () => Response.json(heldProposalInspection(undefined, {
        awaitStep: { generation: 2 + directOffset },
      })),
      proposalResumed: [
        () => Response.json(heldProposalInspection(undefined, {
          awaitStep: { state: 'leased', generation: 3 + directOffset },
          wait: { observations: 3, notBefore: proposalIso(121_000) },
        })),
        () => Response.json(resumedProposalInspection(undefined, {
          awaitStep: { generation: 4 + directOffset },
        })),
      ],
    },
  })
  await direct.run()
  assert.equal(direct.requestsByEvent.proposalResumed.length, 2)
})

test('the guardian probe accepts extra in-flight lease attempts without extra observations', async t => {
  const { run, requestsByEvent } = await journey(t, {
    on: {
      proposalInspect: [
        () => Response.json(observedProposalInspection(undefined, {
          awaitStep: { state: 'pending', generation: 1, attempt: 1 },
          wait: { observations: 0, nextObservationAt: proposalIso(0), lastObservation: undefined },
        })),
        () => Response.json(observedProposalInspection(undefined, {
          awaitStep: { state: 'leased', generation: 1, attempt: 2 },
          wait: { observations: 0, nextObservationAt: null, lastObservation: undefined },
        })),
        () => Response.json(observedProposalInspection(undefined, {
          awaitStep: { state: 'leased', generation: 1, attempt: 2 },
          wait: { observations: 1, nextObservationAt: null, lastObservation: undefined },
        })),
        () => Response.json(observedProposalInspection()),
      ],
      proposalHeld: [
        () => Response.json(observedProposalInspection(undefined, {
          awaitStep: { attempt: 1 },
          wait: { nextObservationAt: proposalIso(60_000) },
        })),
        () => Response.json(observedProposalInspection(undefined, {
          awaitStep: { state: 'leased', attempt: 2 },
          wait: { nextObservationAt: null, observations: 1 },
        })),
        () => Response.json(observedProposalInspection(undefined, {
          awaitStep: { state: 'leased', attempt: 2 },
          wait: { nextObservationAt: null, notBefore: proposalIso(90_000), observations: 2 },
        })),
        () => Response.json(heldProposalInspection(undefined, {
          awaitStep: { attempt: 2 },
        })),
      ],
      proposalResumed: [
        () => Response.json(heldProposalInspection(undefined, {
          run: { nextDueAt: proposalIso(62_000) },
          awaitStep: { state: 'pending', generation: 3, attempt: 1, nextDueAt: proposalIso(62_000) },
          wait: { nextObservationAt: proposalIso(62_000) },
        })),
        () => Response.json(heldProposalInspection(undefined, {
          awaitStep: { state: 'leased', generation: 3, attempt: 2 },
        })),
        () => Response.json(observedProposalInspection(undefined, {
          awaitStep: { generation: 4, attempt: 1, nextDueAt: proposalIso(90_000) },
          wait: { nextObservationAt: proposalIso(90_000), notBefore: proposalIso(90_000), observations: 2 },
        })),
        () => Response.json(observedProposalInspection(undefined, {
          awaitStep: { state: 'leased', generation: 4, attempt: 2 },
          wait: { nextObservationAt: null, notBefore: proposalIso(121_000), observations: 3 },
        })),
        () => Response.json(resumedProposalInspection()),
      ],
    },
  })
  await run()
  assert.equal(requestsByEvent.proposalInspect.length, 4)
  assert.equal(requestsByEvent.proposalHeld.length, 4)
  assert.equal(requestsByEvent.proposalResumed.length, 5)
})

test('the guardian probe accepts typed 409 check.not-waiting on initial proposal check when immediately confirmed by strict hold', async t => {
  const { run, events, requestsByEvent } = await journey(t, {
    on: {
      proposalCheck: () => coordinatorProblem(409, 'check.not-waiting'),
      proposalHeld: () => Response.json(heldProposalInspection()),
      proposalRecheck: () => coordinatorProblem(409, 'check.not-waiting'),
    },
  })
  await run()
  assert.equal(requestsByEvent.proposalCheck.length, 1)
  assert.equal(requestsByEvent.proposalHeld.length, 1)
  assert.equal(requestsByEvent.proposalRecheck.length, 1)
  assert.equal(requestsByEvent.restore.length, 1)
  assert.equal(requestsByEvent.proposalRetry.length, 1)
  assert.equal(requestsByEvent.proposalResumed.length, 1)
  assert.equal(events.includes(250), false)
  assert.equal(events.includes(1_000), false)
})

test('the guardian probe journey uses a deterministic clock independent of the host clock', async t => {
  t.mock.method(Date, 'now', () => Date.parse('2026-01-01T00:00:00.000Z'))
  const { run } = await journey(t)
  await run()
})

test('the guardian probe polls proposal observation up to the 25-second inspection timeout', async t => {
  const unobserved = () => Response.json(unobservedProposalInspection())
  const settled = await journey(t, {
    on: {
      proposalInspect: ({ call }) => (call < 45 ? unobserved() : Response.json(observedProposalInspection())),
    },
  })
  await settled.run()
  assert.equal(settled.requestsByEvent.proposalInspect.length, 46)

  const exhausted = await journey(t, {
    on: { proposalInspect: unobserved },
  })
  await assert.rejects(exhausted.run, { message: 'Guardian preview failed during proposal observation.' })
  assert.equal(exhausted.requestsByEvent.proposalInspect.length, 101)
  assert.equal(exhausted.events.filter(event => event === 250).length, 100)
})

test('the guardian probe refuses proposal check before the observation floor and cleans up', async t => {
  const { run, events, requestsByEvent } = await journey(t, { onWait: () => {} })
  await assert.rejects(run, { message: 'Guardian preview failed during proposal check.' })
  assert.equal(requestsByEvent.proposalCheck, undefined)
  assert.deepEqual(events.slice(-3), [['DELETE', '4100', '/session/acting-for'], 'close', ['stop', runId, '--clean']])
})

for (const [label, step, advanceAt, deltaMs] of [
  ['timer already due before inspect', 'procedure timer', 'inspect', 0],
  ['timer past due before inspect', 'procedure timer', 'inspect', 1],
  ['revocation finishes at due instant', 'revocation', 'revoke', 0],
  ['revocation finishes after due instant', 'revocation', 'revoke', 1],
]) {
  test('the guardian probe enforces due-time ordering when ' + label, async t => {
    const { run, events } = await journey(t, {
      on: {
        procedureTimer: ({ procedureSendAfter, setNow }) => {
          if (advanceAt === 'inspect') setNow(Date.parse(procedureSendAfter) + deltaMs)
          return Response.json(waitingProcedureInspection(procedureSendAfter))
        },
        revoke: ({ procedureSendAfter, setNow }) => {
          if (advanceAt === 'revoke') setNow(Date.parse(procedureSendAfter) + deltaMs)
          return Response.json({ data: { recordId: membership } }, { headers: { ETag: '"revision-revoked"' } })
        },
      },
    })
    await assert.rejects(run, { message: `Guardian preview failed during ${step}.` })
    assert.equal(events.includes(60_000), false)
    if (step === 'procedure timer') {
      assert.equal(events.some(event => Array.isArray(event) && event[0] === 'PATCH'), false)
    }
    assert.deepEqual(events.slice(-3), [['DELETE', '4100', '/session/acting-for'], 'close', ['stop', runId, '--clean']])
  })
}

test('callGuardianFunction invokes rstack function call with verified syntax, project cwd and temp body cleanup', async t => {
  const scratch = await mkdtemp(join(tmpdir(), 'guardian-machine-cli-'))
  t.after(() => rm(scratch, { recursive: true, force: true }))
  const project = join(scratch, 'project')
  const recordFile = join(scratch, 'captured.json')
  const fakeRstack = join(scratch, 'fake-rstack')
  await mkdir(project)
  await writeFile(fakeRstack, `#!${process.execPath}
const fs = require('node:fs')
const args = process.argv.slice(2)
const bodyFile = args[10]
const payload = JSON.parse(fs.readFileSync(bodyFile, 'utf8'))
fs.writeFileSync(process.env.RECORD_FILE, JSON.stringify({
  args,
  cwd: fs.realpathSync(process.cwd()),
  bodyFile,
  bodyMode: fs.statSync(bodyFile).mode & 0o777,
  payload,
}))
process.stdout.write(JSON.stringify({ code: 'call-context.required' }))
process.stderr.write('raw-stderr-secret-token\\n')
process.exitCode = 1
`, { mode: 0o700 })
  const key = 'machine-refusal-key-1'
  const body = { personId: party, sendAfter }
  const result = await callGuardianFunction(
    fakeRstack,
    ['--install-root', '/fixture/install-root'],
    { RECORD_FILE: recordFile },
    project,
    scratch,
    { name: 'start-procedure', role: 'procedure-starter', key, body },
  )
  assert.equal(result.code, 1)
  assert.deepEqual(JSON.parse(result.stdout), { code: 'call-context.required' })
  const captured = JSON.parse(await readFile(recordFile, 'utf8'))
  assert.equal(captured.args.length, 11)
  assert.deepEqual(captured.args.slice(0, 10), [
    '--install-root', '/fixture/install-root',
    'function', 'call', 'start-procedure',
    '--as', 'procedure-starter',
    '--key', key,
    '--body',
  ])
  assert.equal(captured.cwd, await realpath(project))
  assert.deepEqual(captured.payload, body)
  assert.equal(captured.bodyMode, 0o600)
  const fromScratch = relative(scratch, captured.bodyFile)
  assert.ok(fromScratch && !fromScratch.startsWith('..') && !fromScratch.startsWith(sep))
  assert.ok(relative(project, captured.bodyFile).startsWith('..' + sep))
  await assert.rejects(stat(dirname(captured.bodyFile)), { code: 'ENOENT' })
  assert.deepEqual((await readdir(scratch)).sort(), ['captured.json', 'fake-rstack', 'project'])

  // A spawn failure still cleans up the temporary body directory under owned scratch and stays bounded under guardianStep.
  await assert.rejects(
    guardianStep('machine refusal', () => callGuardianFunction(
      join(scratch, 'missing-rstack'),
      ['--install-root', '/fixture/install-root'],
      {},
      project,
      scratch,
      { name: 'start-procedure', role: 'procedure-starter', key, body },
    )),
    error => {
      assert.equal(error.message, 'Guardian preview failed during machine refusal.')
      assert.doesNotMatch(error.message, /missing-rstack|guardian-machine-cli/u)
      return true
    },
  )
  assert.deepEqual((await readdir(scratch)).sort(), ['captured.json', 'fake-rstack', 'project'])

  // A scratch directory inside the staged project is refused without spawning rstack.
  for (const invalidScratch of [project, join(project, 'nested')]) {
    await assert.rejects(
      callGuardianFunction(
        fakeRstack,
        ['--install-root', '/fixture/install-root'],
        { RECORD_FILE: join(scratch, 'must-not-exist.json') },
        project,
        invalidScratch,
        { name: 'start-procedure', role: 'procedure-starter', key, body },
      ),
      /outside the staged project/u,
    )
  }
  assert.deepEqual((await readdir(scratch)).sort(), ['captured.json', 'fake-rstack', 'project'])
})

test('the guardian probe refuses machine start-procedure through the checked-in handler with fresh keys', async t => {
  const start = await stagedHandler(t, 'start-procedure')
  const keys = []
  for (let attempt = 0; attempt < 2; attempt++) {
    const { call, requests: coordRequests } = coordinatorTransport({
      'POST /v1/runs': coordinatorProblem(400, 'call-context.required'),
    })
    const { run } = await journey(t, {
      callMachine: async request => {
        keys.push(request.key)
        assert.equal(request.name, 'start-procedure')
        assert.equal(request.role, 'procedure-starter')
        const ctx = procedureContext(call, { caller: machineCaller, callKey: request.key })
        const response = await start(procedureRequest({ idempotencyKey: request.key, body: request.body }), ctx)
        assert.equal(response.status, 400)
        return { code: 1, stdout: await response.text(), stderr: '' }
      },
    })
    await run()
    assert.deepEqual(coordRequests.map(entry => [entry.method, entry.path]), [
      ['GET', '/v1/workflows/' + procedureWorkflow],
      ['POST', '/v1/runs'],
    ])
    assert.equal(coordRequests[1].body.workflow, procedureWorkflow)
    assert.equal(coordRequests[1].body.workflowRevision, procedureRevision)
    assert.equal(coordRequests[1].body.input.personId, party)
    assert.match(coordRequests[1].body.input.sendAfter, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u)
  }
  assert.equal(keys.length, 2)
  assert.notEqual(keys[0], keys[1])
})

test('the guardian probe starts both independent guardian-procedures from the signed-in page through the checked-in handler with fresh keys', async t => {
  const start = await stagedHandler(t, 'start-procedure')
  const pageKeys = []
  for (let attempt = 0; attempt < 2; attempt++) {
    let starts = 0
    const { call, requests: coordRequests } = coordinatorTransport({
      'POST /v1/runs': () => Response.json(procedureStatus({ runId: starts++ === 0 ? proposalRunId : procedureRunId })),
      ['GET /v1/runs/' + proposalRunId]: () => Response.json(procedureStatus({ runId: proposalRunId })),
      ['GET /v1/runs/' + procedureRunId]: () => Response.json(procedureStatus({ runId: procedureRunId, nextDueAt: sendAfter })),
    })
    const derivedKeys = []
    const invokeStart = async ({ request }) => {
      const key = request.headers.get('idempotency-key')
      assert.ok(key)
      pageKeys.push(key)
      assert.equal(request.headers.get('registry-client'), 'page')
      assert.equal(request.headers.has('authorization'), false)
      const ctx = procedureContext(call, { callKey: key })
      derivedKeys.push(ctx.idempotencyKey('start-procedure'))
      return start(request, ctx)
    }
    const { run, machineCalls } = await journey(t, {
      on: { proposalStart: invokeStart, procedureStart: invokeStart },
    })
    const before = Date.now()
    await run()
    const after = Date.now()
    assert.equal(derivedKeys.length, 2)
    assert.notEqual(derivedKeys[0], derivedKeys[1])
    assert.equal(pageKeys.length, (attempt + 1) * 2)
    for (const key of pageKeys.slice(-2)) assert.notEqual(key, machineCalls[0].key)
    assert.deepEqual(coordRequests.map(entry => [entry.method, entry.path]), [
      ['GET', '/v1/workflows/' + procedureWorkflow],
      ['POST', '/v1/runs'],
      ['GET', '/v1/runs/' + proposalRunId],
      ['GET', '/v1/workflows/' + procedureWorkflow],
      ['POST', '/v1/runs'],
      ['GET', '/v1/runs/' + procedureRunId],
    ])
    for (const [index, expectedDelayMs] of [[1, 0], [4, 45_000]]) {
      const startReq = coordRequests[index]
      assert.equal(startReq.headers.get('idempotency-key'), derivedKeys[index === 1 ? 0 : 1])
      assert.equal(startReq.body.workflow, procedureWorkflow)
      assert.equal(startReq.body.workflowRevision, procedureRevision)
      assert.equal(startReq.body.input.personId, party)
      assert.match(startReq.body.input.sendAfter, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u)
      const sendAfterMs = Date.parse(startReq.body.input.sendAfter)
      assert.ok(sendAfterMs >= before + expectedDelayMs && sendAfterMs <= after + expectedDelayMs)
    }
    for (const request of coordRequests) {
      for (const header of ['registry-acting-for', 'registry-acting-for-actor', 'registry-call-context']) {
        assert.equal(request.headers.get(header), null)
      }
    }
  }
  assert.equal(new Set(pageKeys).size, 4)
})

for (const [name, step, overrides, expectMachineCall] of [
  ['missing coordinator product', 'operator token', {
    report: { products: { breg: 'http://127.0.0.1:4101', documents: 'http://127.0.0.1:4102' } },
  }, false],
  ['missing operator credential', 'operator token', {
    tokens: { 'procedure-operator': { credentials: [] } },
  }, false],
  ['operator list before 403', 'machine refusal', { on: { runsBeforeMachine: Response.json({}, { status: 403 }) } }, false],
  ['operator list before non-empty', 'machine refusal', { on: { runsBeforeMachine: Response.json({ runs: [procedureStatus()] }) } }, false],
  ['operator list before paginated', 'machine refusal', { on: { runsBeforeMachine: Response.json({ runs: [], nextCursor: 'opaque' }) } }, false],
  ['machine call exit 0', 'machine refusal', { machine: { code: 0, stdout: JSON.stringify({ code: 'call-context.required' }), stderr: '' } }, true],
  ['machine call exit 0 admitted', 'machine refusal', { machine: { code: 0, stdout: JSON.stringify(procedureOutput), stderr: '' } }, true],
  ['machine call exit 2', 'machine refusal', { machine: { code: 2, stdout: JSON.stringify({ code: 'call-context.required' }), stderr: '' } }, true],
  ['machine call exit 3', 'machine refusal', { machine: { code: 3, stdout: JSON.stringify({ code: 'call-context.required' }), stderr: '' } }, true],
  ['machine call empty stdout', 'machine refusal', { machine: { code: 1, stdout: '', stderr: '' } }, true],
  ['machine call invalid json', 'machine refusal', { machine: { code: 1, stdout: 'bad request', stderr: '' } }, true],
  ['machine call wrong code', 'machine refusal', { machine: { code: 1, stdout: JSON.stringify({ code: 'session.refused' }), stderr: '' } }, true],
  ['machine call extra fields', 'machine refusal', { machine: { code: 1, stdout: JSON.stringify({ code: 'call-context.required', extra: true }), stderr: '' } }, true],
  ['machine call thrown secret error', 'machine refusal', { machine: new Error('raw-stdout-secret-token Bearer secret-jwt') }, true],
  ['operator list after 500', 'machine refusal', { on: { runsAfterMachine: Response.json({}, { status: 500 }) } }, true],
  ['operator list after admitted run', 'machine refusal', { on: { runsAfterMachine: Response.json({ runs: [procedureStatus()] }) } }, true],
  ['operator list after paginated', 'machine refusal', { on: { runsAfterMachine: Response.json({ runs: [], nextCursor: 'opaque' }) } }, true],
]) {
  test('the guardian probe fails safely before page creation on ' + name, async t => {
    const { run, events, machineCalls, pageCreated } = await journey(t, overrides)
    await assert.rejects(run, error => {
      assert.equal(error.message, `Guardian preview failed during ${step}.`)
      assert.doesNotMatch(error.message, /raw-stdout-secret-token|secret-jwt/u)
      return true
    })
    assert.equal(pageCreated(), false)
    assert.equal(machineCalls.length, expectMachineCall ? 1 : 0)
    assert.deepEqual(events.at(-1), ['stop', runId, '--clean'])
  })
}

test('a guardianship without an ETag stops the run before reservation or sign-in', async t => {
  const grant = Response.json({ data: { recordId: membership } }, { status: 201 })
  const { run, events, requests } = await journey(t, { on: { guardianshipCreate: grant } })
  await assert.rejects(run, { message: 'Guardian preview failed during guardianship registration.' })
  assert.equal(requests.length, 2)
  assert.deepEqual(events.at(-1), ['stop', runId, '--clean'])
})

for (const [name, document] of [
  ['another party', { id: documentId, party: membership }],
  ['no party', { id: documentId }],
  ['no document ID', { party }],
]) {
  test('a reservation with ' + name + ' stops the run before sign-in', async t => {
    const reservation = Response.json({ document }, { status: 201 })
    const { run, events } = await journey(t, { on: { documentReserve: reservation } })
    await assert.rejects(run, { message: 'Guardian preview failed during document reservation.' })
    assert.deepEqual(events.slice(-2), [['POST', '4102', '/v1/documents'], ['stop', runId, '--clean']])
  })
}

for (const [name, data] of [
  ['another party', { id: documentId, party: membership }],
  ['no party', { id: documentId }],
]) {
  test('a represented read with ' + name + ' fails and clears the choice', async t => {
    const invoke = await stagedRead(t)
    const response = await invoke(async () => ({ data }))
    const { run, events } = await journey(t, { on: { firstRead: response } })
    await assert.rejects(run, { message: 'Guardian preview failed during represented read.' })
    assert.deepEqual(events.at(-3), ['DELETE', '4100', '/session/acting-for'])
  })
}

const wrongRunIdentity = [
  ['wrong runId', { runId: otherRunId }],
  ['wrong workflow', { workflow: 'other-procedure' }],
  ['wrong revision', { workflowRevision: otherRevision }],
]
const badActingFor = [
  ['lost choice', null],
  ['changed register', { register: 'urn:test:other', party }],
  ['changed party', { register, party: membership }],
]
const operatorTransportCases = (step, event) => [
  ...[401, 403, 404, 500].map(status => [`${step} ${status}`, step, { on: { [event]: Response.json({}, { status }) } }]),
  [`${step} non-json`, step, { on: { [event]: new Response('raw-secret-operator-body', { status: 200 }) } }],
  [`${step} null body`, step, { on: { [event]: Response.json(null) } }],
  [`${step} thrown secret error`, step, { on: { [event]: new Error('Bearer secret-operator-token') } }],
]
const proposalInspectCase = (label, overrides) => [
  'proposal observation ' + label,
  'proposal observation',
  { on: { proposalInspect: () => Response.json(observedProposalInspection(undefined, overrides)) } },
]
const procedureTimerCase = (label, overrides) => [
  'procedure timer ' + label,
  'procedure timer',
  {
    on: {
      procedureTimer: ({ procedureSendAfter }) => Response.json(
        waitingProcedureInspection(procedureSendAfter, typeof overrides === 'function' ? overrides(procedureSendAfter) : overrides),
      ),
    },
  },
]
const procedureRefusalCase = (label, overrides) => [
  'procedure refusal ' + label,
  'procedure refusal',
  { on: { procedureRefusal: () => Response.json(refusedProcedureInspection(overrides)) } },
]
const proposalCheckCase = (label, overrides) => [
  'proposal check ' + label,
  'proposal check',
  { on: { proposalCheck: () => Response.json(proposalCheckNowResult(undefined, overrides)) } },
]
const proposalHoldCase = (label, overrides) => [
  'proposal hold ' + label,
  'proposal hold',
  { on: { proposalHeld: () => Response.json(heldProposalInspection(undefined, overrides)) } },
]
const checkNotWaiting409 = () => coordinatorProblem(409, 'check.not-waiting')
const proposalCheck409Case = (label, on) => [
  `proposal check 409 followed by ${label} fails immediately`,
  'proposal hold',
  { on: { proposalCheck: checkNotWaiting409, ...on } },
]
const proposalCheck409Held = (label, overrides) =>
  proposalCheck409Case(label, { proposalHeld: () => Response.json(heldProposalInspection(undefined, overrides)) })
const proposalResumeCase = (label, overrides) => [
  'proposal resume ' + label,
  'proposal resume',
  { on: { proposalResumed: () => Response.json(resumedProposalInspection(undefined, overrides)) } },
]

for (const [name, step, overrides] of [
  ['wrong guardian', 'guardian sign-in', { subject: 'unexpected' }],
  ['extra picker label', 'guardian sign-in', { labels: ['guardian', 'checker'] }],
  ...[
    ['list without 200', Response.json({ register, parties }, { status: 403 })],
    ['unlisted child', Response.json({ register, parties: [{ party: membership }] })],
    ['empty list', Response.json({ register, parties: [] })],
    ['missing register', Response.json({ parties })],
    ['empty register', Response.json({ register: '', parties })],
  ].map(([label, reply]) => [label, 'parties list', { on: { partiesList: reply } }]),
  ['choice without 204', 'party choice', { on: { partyChoice: new Response() } }],
  ['refused register', 'party choice', { on: { partyChoice: new Response(null, { status: 400 }) } }],
  ...[
    ['confirmation without 200', Response.json({ actingFor }, { status: 403 })],
    ['missing choice', Response.json({ actingFor: null })],
    ['wrong register', Response.json({ actingFor: { register: 'urn:test:other', party } })],
    ['wrong child', Response.json({ actingFor: { register, party: membership } })],
  ].map(([label, reply]) => [label, 'choice confirmation', { on: { choiceConfirm: reply } }]),
  ['another document', 'represented read', { on: { firstRead: Response.json({ id: party, party }) } }],
  ['read without 200', 'represented read', { on: { firstRead: Response.json({ id: documentId, party }, { status: 201 }) } }],
  ['proposal start refused 400', 'proposal start', { on: { proposalStart: Response.json({ code: 'call-context.required' }, { status: 400 }) } }],
  ['proposal start non-running state', 'proposal start', { on: { proposalStart: Response.json({ ...runningProposalOutput, state: 'finished' }) } }],
  ['proposal start lost choice', 'proposal start', { on: { proposalChoice: Response.json({ actingFor: null }) } }],
  ['proposal start thrown secret error', 'proposal start', { on: { proposalStart: new Error('Bearer secret-page-token') } }],
  ['proposal observation 403', 'proposal observation', { on: { proposalInspect: Response.json({}, { status: 403 }) } }],
  ['proposal observation thrown secret error', 'proposal observation', { on: { proposalInspect: new Error('Bearer secret-operator-token') } }],
  ...wrongRunIdentity.map(([label, run]) => proposalInspectCase(label, { run })),
  ['proposal observation refused read-person fails immediately', 'proposal observation', {
    on: { proposalInspect: () => Response.json(refusedProcedureInspection({ run: { runId: proposalRunId } })) },
  }],
  proposalInspectCase('held in attention fails immediately', {
    run: { state: 'attention', failureCode: 'mandate-not-held', nextDueAt: null },
    wait: { nextObservationAt: null },
  }),
  ['proposal observation early effect on read-person fails immediately', 'proposal observation', {
    on: {
      proposalInspect: () => Response.json(procedureInspection({
        run: { runId: proposalRunId, step: 'read-person', state: 'running', nextDueAt: null },
        steps: [procedureStep('wait-for-send'), procedureStep('read-person', { state: 'leased', attempt: 1 })],
        effects: [acceptedSubmitEffect()],
      })),
    },
  }],
  proposalInspectCase('failed first read without answer fails immediately', { wait: { observations: 1, lastObservation: undefined } }),
  proposalInspectCase('leased extra observation before answer fails immediately', {
    awaitStep: { state: 'leased', generation: 1, attempt: 2 },
    wait: { observations: 2, nextObservationAt: null, lastObservation: undefined },
  }),
  proposalInspectCase('settled generation below 2 fails immediately', { awaitStep: { generation: 1 } }),
  ['proposal observation stays unobserved until poll limit', 'proposal observation', {
    on: { proposalInspect: () => Response.json(unobservedProposalInspection()) },
  }],
  proposalInspectCase('missing read-person step', {
    steps: [
      procedureStep('wait-for-send'),
      procedureStep('submit-enrolment', { commandPrepared: true }),
      procedureStep('await-proposal', { state: 'pending', generation: 2, attempt: 0, nextDueAt: proposalIso(900_000) }),
    ],
  }),
  proposalInspectCase('read-person not delivered', {
    steps: [
      procedureStep('wait-for-send'),
      procedureStep('read-person', { state: 'unknown' }),
      procedureStep('submit-enrolment', { commandPrepared: true }),
      procedureStep('await-proposal', { state: 'pending', generation: 2, attempt: 0, nextDueAt: proposalIso(900_000) }),
    ],
  }),
  proposalInspectCase('missing accepted submit effect', { effects: [] }),
  proposalInspectCase('unknown submit effect state', { effects: [acceptedSubmitEffect({ state: 'unknown' })] }),
  proposalInspectCase('wrong submit effect operation', {
    effects: [acceptedSubmitEffect({ operation: { ...submitProposalOperation, id: 'breg.start-proposal/v1' } })],
  }),
  proposalInspectCase('missing wait', { waits: [] }),
  proposalInspectCase('second observation instead of first', { wait: { observations: 2 } }),
  ...[
    ['wrong state', { state: 'draft' }],
    ['wrong turn', { turn: 'party' }],
    ['wrong submissionVersion', { submissionVersion: 2 }],
    ['handoffRefusal present', { handoffRefusal: 'review.refused' }],
    ['stateSince mismatch', { stateSince: proposalIso(1_000) }],
  ].map(([label, patch]) => proposalInspectCase(label, { wait: { lastObservation: proposalLastObservation(proposalIso(0), patch) } })),
  proposalInspectCase('requestLink present', { wait: { requestLink: 'https://civil-register.example.org/proposals/1' } }),
  proposalInspectCase('nextObservationAt before notBefore', { wait: { nextObservationAt: proposalIso(30_000) } }),
  ...[
    ['duplicate runId', Response.json(runningProposalOutput)],
    ['mismatched revision', Response.json({ ...runningProcedureOutput, workflowRevision: otherRevision })],
    ...[201, 400, 403, 500].map(status => [
      String(status),
      Response.json(status === 400 ? { code: 'call-context.required' } : runningProcedureOutput, { status }),
    ]),
    ['non-json', new Response('raw-secret-page-body', { status: 200 })],
    ['null body', Response.json(null)],
    ['array body', Response.json([runningProcedureOutput])],
    ['extra field', Response.json({ ...runningProcedureOutput, extra: 'leak' })],
    ['missing state', Response.json({ runId: procedureRunId, workflow: procedureWorkflow, workflowRevision: procedureRevision })],
    ['wrong workflow', Response.json({ ...runningProcedureOutput, workflow: 'other-procedure' })],
    ['invalid revision', Response.json({ ...runningProcedureOutput, workflowRevision: 'not-a-sha256' })],
    ['empty runId', Response.json({ ...runningProcedureOutput, runId: '' })],
    ['invalid runId', Response.json({ ...runningProcedureOutput, runId: 'not-a-uuid' })],
    ['unhyphenated runId', Response.json({ ...runningProcedureOutput, runId })],
    ...['finished', 'attention', 'failed'].map(state => ['state ' + state, Response.json({ ...runningProcedureOutput, state })]),
    ['thrown secret error', new Error('Bearer secret-page-token')],
  ].map(([label, reply]) => ['procedure start ' + label, 'procedure start', { on: { procedureStart: reply } }]),
  ['procedure start selection status 403', 'procedure start', { on: { procedureChoice: Response.json({ actingFor }, { status: 403 }) } }],
  ...badActingFor.map(([label, value]) => ['procedure start ' + label, 'procedure start', { on: { procedureChoice: Response.json({ actingFor: value }) } }]),
  ...operatorTransportCases('procedure timer', 'procedureTimer'),
  ...wrongRunIdentity.map(([label, run]) => procedureTimerCase(label, { run })),
  ...['finished', 'attention', 'failed'].map(state => procedureTimerCase('state ' + state, { run: { state } })),
  ...['read-person', 'submit-enrolment', 'read-refused'].map(step => procedureTimerCase('step ' + step, { run: { step } })),
  procedureTimerCase('non-null outcome', { run: { outcome: 'mandate-not-held' } }),
  procedureTimerCase('non-null output', { run: { output: { refusalCode: 'mandate-not-held' } } }),
  procedureTimerCase('failureCode', { run: { failureCode: 'mandate-not-held' } }),
  ...['uncertain', 'restoreReviewRequired', 'cancelRequested', 'authoredCancelRequested'].map(flag =>
    procedureTimerCase(flag, { run: { [flag]: true } })),
  procedureTimerCase('null nextDueAt', { run: { nextDueAt: null } }),
  procedureTimerCase('invalid nextDueAt', { run: { nextDueAt: '2026-12-20' } }),
  procedureTimerCase('mismatched nextDueAt', dueAt => ({ run: { nextDueAt: new Date(Date.parse(dueAt) + 1_000).toISOString() } })),
  procedureTimerCase('empty steps', { steps: [] }),
  procedureTimerCase('extra step', dueAt => ({
    steps: [
      procedureStep('wait-for-send', { state: 'pending', attempt: 0, nextDueAt: dueAt }),
      procedureStep('read-person', { state: 'pending', attempt: 0 }),
    ],
  })),
  procedureTimerCase('step not pending', dueAt => ({
    steps: [procedureStep('wait-for-send', { state: 'leased', attempt: 1, nextDueAt: dueAt })],
  })),
  procedureTimerCase('step nextDueAt mismatch', dueAt => ({
    steps: [procedureStep('wait-for-send', { state: 'pending', attempt: 0, nextDueAt: new Date(Date.parse(dueAt) + 1_000).toISOString() })],
  })),
  procedureTimerCase('non-empty effects', { effects: [acceptedSubmitEffect()] }),
  procedureTimerCase('non-empty waits', { waits: [{ step: 'await-proposal' }] }),
  ['failed revocation', 'revocation', { on: { revoke: new Response(null, { status: 412 }) } }],
  ['revocation without ETag', 'revocation', { on: { revoke: Response.json({ data: { recordId: membership } }) } }],
  ['revocation unchanged ETag', 'revocation', {
    on: { revoke: Response.json({ data: { recordId: membership } }, { headers: { ETag: '"revision"' } }) },
  }],
  ...[200, 401, 403, 503].map(status =>
    ['revoked read ' + status, 'revoked read', { on: { revokedRead: Response.json(missing, { status }) } }]),
  ['another 404', 'revoked read', { on: { revokedRead: Response.json({ code: 'other' }, { status: 404 }) } }],
  ['timeout', 'revoked read', { on: { revokedRead: new Error('unexpected raw timeout') } }],
  ...badActingFor.map(([label, value]) => [label, 'revoked read', { on: { revokedChoice: Response.json({ actingFor: value }) } }]),
  ...operatorTransportCases('procedure refusal', 'procedureRefusal'),
  ...wrongRunIdentity.map(([label, run]) => procedureRefusalCase(label, { run })),
  ['procedure refusal stays running until poll limit', 'procedure refusal', {
    on: {
      procedureRefusal: () => Response.json(procedureInspection({
        run: { step: 'read-person', state: 'running', nextDueAt: null },
        steps: [procedureStep('wait-for-send'), procedureStep('read-person', { state: 'leased' })],
      })),
    },
  }],
  ['procedure refusal running on submit continuation fails immediately', 'procedure refusal', {
    on: {
      procedureRefusal: Response.json(procedureInspection({
        run: { step: 'submit-enrolment', state: 'running', nextDueAt: null },
        steps: [
          procedureStep('wait-for-send'),
          procedureStep('read-person'),
          procedureStep('submit-enrolment', { state: 'pending', attempt: 0 }),
        ],
      })),
    },
  }],
  ...['failed', 'attention', 'cancelled', 'expired'].map(state => procedureRefusalCase('state ' + state, { run: { state } })),
  ...['submit-refused', 'applied', 'read-person', 'wait-for-send'].map(step => procedureRefusalCase('step ' + step, { run: { step } })),
  ...['applied', 'other', null].map(outcome => procedureRefusalCase('outcome ' + outcome, { run: { outcome } })),
  ...[
    ['null', null],
    ['empty object', {}],
    ['string', 'mandate-not-held'],
    ['wrong code', { refusalCode: 'other' }],
    ['extra field', { refusalCode: 'mandate-not-held', extra: true }],
  ].map(([label, output]) => procedureRefusalCase('output ' + label, { run: { output } })),
  procedureRefusalCase('failureCode', { run: { failureCode: 'mandate-not-held' } }),
  procedureRefusalCase('non-null nextDueAt', { run: { nextDueAt: sendAfter } }),
  procedureRefusalCase('uncertain', { run: { uncertain: true } }),
  procedureRefusalCase('missing read-person step', { steps: [procedureStep('wait-for-send'), procedureStep('read-refused')] }),
  ...['submit-enrolment', 'submit-refused', 'await-proposal', 'applied'].map(extra =>
    procedureRefusalCase('extra step ' + extra, { steps: [...refusedSteps(), procedureStep(extra)] })),
  procedureRefusalCase('step not delivered', { steps: refusedSteps({ state: 'unknown' }) }),
  procedureRefusalCase('step zero attempts', { steps: refusedSteps({ attempt: 0 }) }),
  procedureRefusalCase('non-empty effects', { effects: [acceptedSubmitEffect()] }),
  procedureRefusalCase('non-empty waits', { waits: [{ step: 'await-proposal' }] }),
  ...[
    ['wrong code', () => coordinatorProblem(409, 'retry.refused')],
    ['wrong type', () => coordinatorProblem(409, 'check.not-waiting', { type: 'https://id.registrystack.org/problems/registry-coordinator/other/not-waiting' })],
    ['wrong body status', () => coordinatorProblem(409, 'check.not-waiting', { status: 400 })],
    ['non-problem content-type', () => coordinatorProblem(409, 'check.not-waiting', { headers: {} })],
    ['non-json', () => new Response('raw-secret-operator-body', { status: 409, headers: { 'Content-Type': 'application/problem+json' } })],
    ['null body', () => Response.json(null, { status: 409, headers: { 'Content-Type': 'application/problem+json' } })],
  ].map(([label, reply]) => ['proposal check 409 ' + label, 'proposal check', { on: { proposalCheck: reply } }]),
  ['proposal check 403', 'proposal check', { on: { proposalCheck: Response.json({}, { status: 403 }) } }],
  ...[
    ['wrong runId', { runId: otherRunId }],
    ['wrong step', { step: 'wait-for-send' }],
    ['nextObservationAt before floor', { nextObservationAt: proposalIso(29_000) }],
    ['nextObservationAt not brought forward', { nextObservationAt: proposalIso(900_000) }],
    ['observations advanced while pending', { observations: 2 }],
  ].map(([label, overrides]) => proposalCheckCase(label, overrides)),
  ['proposal check thrown secret error', 'proposal check', { on: { proposalCheck: new Error('Bearer secret-operator-token') } }],
  ['proposal hold stays running until poll limit', 'proposal hold', {
    on: { proposalHeld: () => Response.json(observedProposalInspection(undefined, { wait: { nextObservationAt: proposalIso(60_000) } })) },
  }],
  ['proposal hold finished applied route fails immediately', 'proposal hold', { on: { proposalHeld: () => Response.json(appliedProposalInspection()) } }],
  ['proposal hold refusal route fails immediately', 'proposal hold', { on: { proposalHeld: () => Response.json(submitRefusedProposalInspection()) } }],
  ...[
    ['wrong failureCode', { run: { failureCode: 'proposal-unreadable' }, awaitStep: { failureCode: 'proposal-unreadable' } }],
    ['nextObservationAt still scheduled', { wait: { nextObservationAt: proposalIso(900_000) } }],
    ['changed first observation', { wait: { lastObservation: proposalLastObservation(proposalIso(60_000)) } }],
    ['extra submit effect', { effects: [acceptedSubmitEffect(), acceptedSubmitEffect()] }],
    ['changed timeout', { wait: { timeoutAt: proposalIso(86_401_000) } }],
    ['unchanged observation count', { wait: { observations: 1 } }],
    ['unchanged floor', { wait: { notBefore: proposalIso(30_000) } }],
    ['different generation from observed', { awaitStep: { generation: 3 } }],
  ].map(([label, overrides]) => proposalHoldCase(label + ' fails immediately', overrides)),
  ['proposal hold shifted generation mismatch fails immediately', 'proposal hold', {
    on: {
      proposalInspect: () => Response.json(observedProposalInspection(undefined, { awaitStep: { generation: 12 } })),
      proposalHeld: () => Response.json(heldProposalInspection(undefined, { awaitStep: { generation: 13 } })),
    },
  }],
  ['proposal hold pending extra observation fails immediately', 'proposal hold', {
    on: {
      proposalHeld: () => Response.json(observedProposalInspection(undefined, {
        awaitStep: { attempt: 1 },
        wait: { nextObservationAt: proposalIso(60_000), observations: 2 },
      })),
    },
  }],
  ['proposal hold leased extra observation fails immediately', 'proposal hold', {
    on: {
      proposalHeld: () => Response.json(observedProposalInspection(undefined, {
        awaitStep: { state: 'leased', attempt: 2 },
        wait: { nextObservationAt: null, notBefore: proposalIso(90_000), observations: 3 },
      })),
    },
  }],
  proposalCheck409Case('running pending step', {
    proposalHeld: () => Response.json(observedProposalInspection(undefined, { wait: { nextObservationAt: proposalIso(60_000) } })),
  }),
  proposalCheck409Case('running leased step', {
    proposalHeld: () => Response.json(observedProposalInspection(undefined, {
      awaitStep: { state: 'leased', attempt: 1 },
      wait: { nextObservationAt: null, notBefore: proposalIso(90_000), observations: 2 },
    })),
  }),
  ...[
    ['unchanged observation count', { wait: { observations: 1 } }],
    ['extra observation increment', { wait: { observations: 3 } }],
    ['unchanged floor', { wait: { notBefore: proposalIso(30_000) } }],
    ['wrong runId', { run: { runId: otherRunId } }],
    ['wrong workflowRevision', { run: { workflowRevision: otherRevision } }],
    ['wrong failureCode', { run: { failureCode: 'proposal-unreadable' }, awaitStep: { failureCode: 'proposal-unreadable' } }],
    ['changed submit effect', { effects: [acceptedSubmitEffect({ operationRevision: otherRevision })] }],
    ['changed timeout', { wait: { timeoutAt: proposalIso(86_401_000) } }],
    ['changed observationLimit', { wait: { observationLimit: 2882 } }],
    ['changed lastObservation', { wait: { lastObservation: proposalLastObservation(proposalIso(60_000)) } }],
  ].map(([label, overrides]) => proposalCheck409Held(label, overrides)),
  proposalCheck409Case('finished applied route', { proposalHeld: () => Response.json(appliedProposalInspection()) }),
  proposalCheck409Case('post-hold recheck 200', {
    proposalHeld: () => Response.json(heldProposalInspection()),
    proposalRecheck: () => Response.json(proposalCheckNowResult()),
  }),
  proposalCheck409Case('post-hold recheck 409 wrong code', {
    proposalHeld: () => Response.json(heldProposalInspection()),
    proposalRecheck: () => coordinatorProblem(409, 'retry.refused'),
  }),
  ...[
    ['200 instead of 409', () => Response.json(proposalCheckNowResult())],
    ['409 wrong code', () => coordinatorProblem(409, 'retry.refused')],
    ['409 non-problem content-type', () => coordinatorProblem(409, 'check.not-waiting', { headers: {} })],
  ].map(([label, reply]) => ['proposal hold recheck ' + label, 'proposal hold', { on: { proposalRecheck: reply } }]),
  ['proposal hold thrown secret error', 'proposal hold', { on: { proposalHeld: new Error('Bearer secret-operator-token') } }],
  ['mandate restoration 412 stale ETag', 'mandate restoration', { on: { restore: new Response(null, { status: 412 }) } }],
  ['mandate restoration 403', 'mandate restoration', { on: { restore: new Response(null, { status: 403 }) } }],
  ['mandate restoration thrown secret error', 'mandate restoration', { on: { restore: new Error('Bearer secret-operator-token') } }],
  ...[
    ['409 refused', () => coordinatorProblem(409, 'retry.refused')],
    ['403', Response.json({}, { status: 403 })],
    ['201', Response.json({ runId: proposalRunId, status: 'retry-scheduled' }, { status: 201 })],
    ['wrong runId', Response.json({ runId: otherRunId, status: 'retry-scheduled' })],
    ['wrong status', Response.json({ runId: proposalRunId, status: 'running' })],
    ['extra field', Response.json({ runId: proposalRunId, status: 'retry-scheduled', extra: true })],
    ['thrown secret error', new Error('Bearer secret-operator-token')],
  ].map(([label, reply]) => ['proposal retry ' + label, 'proposal retry', { on: { proposalRetry: reply } }]),
  ['proposal resume stays paused until poll limit', 'proposal resume', {
    on: {
      proposalResumed: () => Response.json(observedProposalInspection(undefined, {
        awaitStep: { generation: 4 },
        wait: { nextObservationAt: proposalIso(90_000), notBefore: proposalIso(90_000), observations: 2 },
      })),
    },
  }],
  ['proposal resume held again at generation 3 fails immediately', 'proposal resume', {
    on: {
      proposalResumed: () => Response.json(heldProposalInspection(undefined, {
        awaitStep: { generation: 3 },
        wait: { observations: 3, notBefore: proposalIso(120_000) },
      })),
    },
  }],
  ['proposal resume finished applied route fails immediately', 'proposal resume', { on: { proposalResumed: () => Response.json(appliedProposalInspection()) } }],
  ['proposal resume refusal route fails immediately', 'proposal resume', { on: { proposalResumed: () => Response.json(submitRefusedProposalInspection()) } }],
  ...[
    ['observedAt before floor', { wait: { lastObservation: proposalLastObservation(proposalIso(89_000), { stateSince: proposalIso(0) }) } }],
    ['changed stateSince', { wait: { lastObservation: proposalLastObservation(proposalIso(91_000)) } }],
    ['reviewer changed state', {
      wait: { lastObservation: proposalLastObservation(proposalIso(91_000), { state: 'applied', turn: 'nobody', stateSince: proposalIso(0) }) },
    }],
    ['unchanged observation count', { wait: { observations: 2 } }],
    ['extra observation count', { wait: { observations: 4 } }],
    ['extra submit effect', { effects: [acceptedSubmitEffect(), acceptedSubmitEffect()] }],
    ['changed timeout', { wait: { timeoutAt: proposalIso(86_401_000) } }],
    ['changed observationLimit', { wait: { observationLimit: 2882 } }],
    ['original generation', { awaitStep: { generation: 2 } }],
    ['wrong generation', { awaitStep: { generation: 3 } }],
  ].map(([label, overrides]) => proposalResumeCase(label + ' fails immediately', overrides)),
  ['proposal resume shifted retry generation fails immediately', 'proposal resume', {
    on: {
      proposalInspect: () => Response.json(observedProposalInspection(undefined, { awaitStep: { generation: 12 } })),
      proposalHeld: () => Response.json(heldProposalInspection(undefined, { awaitStep: { generation: 12 } })),
      proposalResumed: () => Response.json(resumedProposalInspection(undefined, { awaitStep: { generation: 13 } })),
    },
  }],
  ['proposal resume pending extra observation fails immediately', 'proposal resume', {
    on: {
      proposalResumed: () => Response.json(observedProposalInspection(undefined, {
        awaitStep: { generation: 4, attempt: 1 },
        wait: { nextObservationAt: proposalIso(90_000), notBefore: proposalIso(90_000), observations: 3 },
      })),
    },
  }],
  ['proposal resume leased extra observation fails immediately', 'proposal resume', {
    on: {
      proposalResumed: () => Response.json(observedProposalInspection(undefined, {
        awaitStep: { state: 'leased', generation: 4, attempt: 2 },
        wait: { nextObservationAt: null, notBefore: proposalIso(90_000), observations: 4 },
      })),
    },
  }],
  ['proposal resume paused before floor fails immediately', 'proposal resume', {
    on: {
      proposalResumed: () => Response.json(observedProposalInspection(undefined, {
        awaitStep: { generation: 4 },
        wait: { nextObservationAt: proposalIso(89_000), notBefore: proposalIso(90_000), observations: 2 },
      })),
    },
  }],
  ['proposal resume lost choice fails immediately', 'proposal resume', { on: { resumedChoice: Response.json({ actingFor: null }) } }],
  ['proposal resume thrown secret error', 'proposal resume', { on: { proposalResumed: new Error('Bearer secret-operator-token') } }],
  ['clear without 204', 'clearing the choice', { clear: new Response() }],
]) {
  test('the guardian probe fails safely and cleans up on ' + name, async t => {
    const { run, events, requestsByEvent } = await journey(t, overrides)
    await assert.rejects(run, error => {
      assert.equal(error.message, 'Guardian preview failed during ' + step + '.')
      assert.doesNotMatch(error.message, /raw-secret-page-body|secret-page-token|raw-secret-operator-body|secret-operator-token/u)
      return true
    })
    if (step === 'parties list') {
      assert.deepEqual(events.at(-3), ['GET', '4100', '/registry/civil-register/v1/acting-for/parties'])
    } else if (step === 'party choice') {
      assert.deepEqual(events.at(-3), ['PUT', '4100', '/session/acting-for'])
    } else if ([
      'choice confirmation', 'represented read', 'proposal start', 'proposal observation',
      'procedure start', 'procedure timer', 'revocation', 'revoked read', 'procedure refusal',
      'proposal check', 'proposal hold', 'mandate restoration', 'proposal retry', 'proposal resume',
    ].includes(step)) {
      assert.deepEqual(events.at(-3), ['DELETE', '4100', '/session/acting-for'])
      if (step === 'choice confirmation') assert.deepEqual(events.at(-4), ['GET', '4100', '/session/me'])
      if (step === 'proposal start' || step === 'proposal observation') {
        assert.equal(requestsByEvent.procedureStart, undefined)
        assert.equal(events.some(event => Array.isArray(event) && event[0] === 'PATCH'), false)
      }
      if (step === 'procedure start' || step === 'procedure timer') {
        assert.equal(events.some(event => Array.isArray(event) && event[0] === 'PATCH'), false)
      }
      if (step === 'proposal check') {
        assert.equal(requestsByEvent.proposalHeld, undefined)
        assert.equal(requestsByEvent.proposalRecheck, undefined)
        assert.equal(requestsByEvent.restore, undefined)
      }
      if (step === 'proposal hold') {
        if (name.startsWith('proposal check 409 followed by ')) {
          assert.equal(requestsByEvent.proposalHeld?.length, 1)
          if (!name.includes('post-hold recheck')) assert.equal(requestsByEvent.proposalRecheck, undefined)
        }
        assert.equal(requestsByEvent.restore, undefined)
        assert.equal(requestsByEvent.proposalRetry, undefined)
      }
      if (step === 'mandate restoration') {
        assert.equal(requestsByEvent.proposalRetry, undefined)
        assert.equal(requestsByEvent.proposalResumed, undefined)
      }
      if (step === 'proposal retry') {
        assert.equal(requestsByEvent.proposalResumed, undefined)
      }
      if (name.endsWith(' fails immediately')) {
        assert.equal(events.includes(250), false)
        assert.equal(events.includes(1_000), false)
      }
    }
    assert.deepEqual(events.slice(-2), ['close', ['stop', runId, '--clean']])
  })
}

for (const source of ['report', 'manifest']) {
  test('the guardian probe rejects binding keys and paths in the ' + source, async t => {
    for (const leak of [
      { key_file: 'private' }, { privateKeyRef: 'private' }, { signingKeyRef: 'private' },
      { file: 'private/documents-mandate-civil-register-key' }, { file: 'private/session-call-context-key' },
      { file: 'private/session-call-context-jwks' }, { jwk: { kty: 'EC', d: 'private' } },
      { ref: 'secret:file/checker' },
    ]) {
      const { run, events } = await journey(t, { [source]: { nested: leak } })
      await assert.rejects(run, { message: 'Guardian preview failed during disclosure check.' })
      assert.deepEqual(events.slice(1), [['stop', runId, '--clean']])
    }
  })
}

// The runtime commits uncertain=true on a mutation before it sends the call
// (Store::before_io) and clears it in the transaction that records the answer.
// An inspection between those commits sees the run and the submit step
// uncertain and the submit effect unknown.
const submitInFlight = ({ run = {}, submit = {}, steps, effects } = {}) => procedureInspection({
  run: { runId: proposalRunId, step: 'submit-enrolment', state: 'running', nextDueAt: null, uncertain: true, ...run },
  steps: steps ?? [
    procedureStep('wait-for-send'),
    procedureStep('read-person'),
    procedureStep('submit-enrolment', { state: 'leased', attempt: 1, commandPrepared: true, uncertain: true, ...submit }),
  ],
  effects: effects ?? [acceptedSubmitEffect({ state: 'unknown' })],
})

test('the guardian probe accepts the Proposal submit in flight between its intent and answer commits', async t => {
  const { run, requestsByEvent } = await journey(t, {
    on: {
      proposalInspect: [
        () => Response.json(submitInFlight({ run: { uncertain: false }, submit: { uncertain: false }, effects: [] })),
        () => Response.json(submitInFlight()),
        () => Response.json(observedProposalInspection()),
      ],
    },
  })
  await run()
  assert.equal(requestsByEvent.proposalInspect.length, 3)
})

for (const [label, inspection] of [
  ['uncertain submit no longer leased', submitInFlight({ submit: { state: 'pending', attempt: 1 } })],
  ['uncertain submit with an accepted effect', submitInFlight({ effects: [acceptedSubmitEffect()] })],
  ['unknown submit effect on a certain step', submitInFlight({ run: { uncertain: false }, submit: { uncertain: false } })],
  ['uncertain run on a certain submit', submitInFlight({ submit: { uncertain: false }, effects: [] })],
  ['uncertain delivered read-person', submitInFlight({
    steps: [
      procedureStep('wait-for-send'),
      procedureStep('read-person', { uncertain: true }),
      procedureStep('submit-enrolment', { state: 'leased', attempt: 1, commandPrepared: true, uncertain: true }),
    ],
  })],
  ['uncertain run at await-proposal', observedProposalInspection(undefined, { run: { uncertain: true } })],
]) {
  test('the guardian probe fails proposal observation on ' + label, async t => {
    const { run } = await journey(t, { on: { proposalInspect: () => Response.json(inspection) } })
    await assert.rejects(run, { message: 'Guardian preview failed during proposal observation.' })
  })
}

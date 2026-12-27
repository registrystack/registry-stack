// A service's own functions run unchanged on the reference host, through the
// defineFunction binding each compiled function exports, as under rstack dev. The tests play
// Session: each page call gets a pass and the platform headers Session's check sets, and the
// functions door admits the pass for the function's declared products only.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { request } from 'node:http'
import { createRequire } from 'node:module'
import { SocketAddress } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { isDeepStrictEqual } from 'node:util'
import connectionLiterals from './connection-literals.json' with { type: 'json' }
import { bundleDigest, startHost } from '../host.mjs'
import { clientPackage, permitReviewBundle, startSession, stubBreg } from './service-bundle.mjs'

const skip = !clientPackage && 'Set REFERENCE_CLIENT_PACKAGE to the installed and built client package.'
const coordinatorCaller = { kind: 'service', via: 'coordinator', role: null, clientId: 'test-coordinator' }
// The bearer a page's own request may carry. Session's door never hands it on.
const person = 'Bearer synthetic.person.token'
// The actor's own BReg credential, which Session's door swaps a live pass for.
const credential = 'Bearer synthetic.actor.credential'
const signedIn = { subject: 'synthetic-applicant', issuer: 'https://identity.example.test', signInKind: 'applicant' }
const publicOrigin = 'https://apply.example.test'
const application = { applicationId: 'application-1', revisionId: 'revision-1', activity: 'Night roadworks', site: 'Harbour road' }
const callIdShape = /^[0-9a-f]{32}$/u

let scratch
let service
let breg
let session
let host
const outcomes = []

before(async () => {
  if (skip) return
  scratch = await mkdtemp(join(tmpdir(), 'reference-functions-'))
  service = await permitReviewBundle(scratch)
  breg = await stubBreg()
  session = await startSession({ manifest: service.manifest, breg: breg.origin, credential, person: signedIn })
  host = await startHost(service.bundle, await bundleDigest(service.bundle), {
    functionsPort: 0, pagesPort: 0, publicOrigin, productsUrl: session.productsUrl,
    report: outcome => outcomes.push(outcome),
  })
})

after(async () => {
  await host?.close()
  await session?.close()
  await breg?.close()
  if (scratch) await rm(scratch, { recursive: true })
})

const upstreamDnsHost = new URL(publicOrigin).hostname
const [allowedIpv4, otherIpv4] = connectionLiterals.allowed.filter(host => !host.includes(':'))
const [allowedIpv6, otherIpv6] = connectionLiterals.allowed.filter(host => host.includes(':'))
const syntheticCaPem = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n'

async function startDevConnectionsHost(t, {
  root, bundle, digest, manifest, door, credentials, caPem, host, postgresPort, tcpPort, database,
}) {
  const devRoot = join(root, 'dev')
  await mkdir(devRoot, { recursive: true })
  const caFile = join(devRoot, 'postgres-ca.crt')
  const credentialFile = join(devRoot, 'connection-ledger')
  await writeFile(caFile, caPem, { mode: 0o600 })
  await writeFile(credentialFile, JSON.stringify(credentials), { mode: 0o600 })
  const devPreview = {
    functionConnections: {
      ledger: { kind: 'postgres', port: postgresPort, database, caFile, credentialFile },
      terminal: { kind: 'tcp', host, port: tcpPort },
    },
  }
  const preview = pathToFileURL(join(clientPackage, 'preview') + '/')
  const { manifestFunctionLimits, readFunctionConnections } = await import(new URL('config.mjs', preview).href)
  const { createFunctionGenerations } = await import(new URL('function-generation.mjs', preview).href)
  const { functionHostAuthorizer, startFunctionHost } = await import(new URL('host.mjs', preview).href)
  const { functionDiagnosticScrubber, singleLogLine } = await import(new URL('log.mjs', preview).href)
  const functionLimits = manifestFunctionLimits(
    { ...manifest.preview, functions: manifest.functions.map(item => item.id) },
    manifest.functions,
  )
  const functionTimeouts = Object.fromEntries(
    Object.entries(functionLimits).map(([name, limits]) => [name, limits.timeoutSeconds * 1000]),
  )
  const hostKey = 'synthetic-dev-connections-key-0123456789'
  const generations = createFunctionGenerations({
    childEntry: join(clientPackage, 'preview', 'function-child.mjs'),
    pointer: join(devRoot, 'functions-generation.json'),
    async load() {
      const functions = await Promise.all(manifest.functions.map(async item => {
        const { id: name, timeoutSeconds, bodyBytes } = item
        const secrets = Object.freeze({})
        const connections = await readFunctionConnections(devPreview, item)
        const scrub = functionDiagnosticScrubber(secrets, connections)
        return {
          name, module: join(bundle, item.entry), scrub,
          host: {
            productsUrl: door.productsUrl, secrets, connections, bundleDigest: digest,
            declarationDigest: manifest.declarationDigest, serviceId: manifest.serviceId,
            limits: { timeoutSeconds, bodyBytes }, dev: { showErrors: true },
          },
          log: line => console.error(singleLogLine(scrub(
            'Function ' + name + ' call ' + (line.callId ?? 'without an ID') + ' [' + line.level + ']: ' + line.message))),
        }
      }))
      return {
        functions,
        policy: { coordinatorFunctions: new Set() },
        functionLimits,
        machineFunctions: new Set(),
        functionTimeouts,
      }
    },
  })
  try {
    await generations.start()
    const devHost = await startFunctionHost(undefined, {
      authorize: functionHostAuthorizer(hostKey),
      coordinatorOnly: new Set(),
      machineFunctions: new Set(),
      generations,
    })
    t.after(() => devHost.close())
    t.after(() => generations.close())
    return { origin: devHost.origin, headers: { 'x-registry-preview-function': hostKey } }
  } catch (error) {
    await generations.close()
    throw error
  }
}

test('the compiled binding receives its connections and never sees the mounted connection credential as a secret', { skip }, async t => {
  const root = await mkdtemp(join(tmpdir(), 'reference-compiled-connections-'))
  t.after(() => rm(root, { recursive: true }))
  const bundle = join(root, 'bundle')
  await mkdir(join(bundle, 'functions'), { recursive: true })
  await mkdir(join(bundle, 'web'))
  const credentials = { user: 'fixture+user', password: 'canary p@ss:%/#?' }
  const encodedPassword = encodeURIComponent(credentials.password)
  const doubleEncodedPassword = encodeURIComponent(encodedPassword)
  const authorUrl = `postgresql://${encodeURIComponent(credentials.user)}:${encodedPassword}@connection-ledger:15432/${encodeURIComponent('public records/#')}`
  const functions = {
    listed: {
      page: true, products: {}, secrets: [],
      connections: [{ name: 'ledger', kind: 'postgres' }, { name: 'terminal', kind: 'tcp' }],
    },
    unlisted: { page: true, products: {}, secrets: [], connections: [] },
  }
  // Compile the generated binding beside each function just as the preview bundles do.
  const { generatePreviewFunctionBinding } = await import(pathToFileURL(join(clientPackage, 'generate-service.ts')).href)
  const { build } = createRequire(join(clientPackage, 'package.json'))('esbuild')
  const binding = generatePreviewFunctionBinding({ registers: {}, functions })
  for (const name of Object.keys(functions)) {
    const handler = name === 'listed'
      ? `(request, ctx) => {
          const params = new URL(request.url).searchParams
          const ledger = ctx.connections.ledger
          const terminal = ctx.connections.terminal
          if (params.get('probe') === 'redact') {
            const encoded = encodeURIComponent(ledger.password)
            const doubleEncoded = encodeURIComponent(encoded)
            const builtUrl = 'postgresql://' + encodeURIComponent(ledger.user) + ':' + encoded
              + '@' + ledger.host + ':' + ledger.port + '/' + encodeURIComponent(ledger.database)
            const detail = ['compiled diagnostic', builtUrl, ledger.password, encoded, doubleEncoded].join(' ')
            ctx.log.warn(detail)
            throw new FunctionProblem(422, 'ledger.unavailable', detail, { context: detail })
          }
          const matchSan = params.get('matchSan') ?? ''
          const wrongSan = params.get('wrongSan') ?? ''
          const unexpectedKeys = ['migrations', 'migration', 'caBundleFile', 'url', 'serverName', 'tls']
          const hasUnexpected = (value: unknown) => typeof value === 'object' && value !== null
            && unexpectedKeys.some(key => key in value)
          const ssl = ledger.ssl
          return Response.json({
            secrets: Object.keys(ctx.secrets),
            connections: Object.keys(ctx.connections).sort(),
            connectionsFrozen: Object.isFrozen(ctx.connections),
            ledgerType: typeof ledger,
            ledgerKeys: Object.keys(ledger).sort(),
            ledgerFrozen: Object.isFrozen(ledger),
            ledgerHost: ledger.host,
            ledgerPort: ledger.port,
            ledgerDatabase: ledger.database,
            ledgerUser: ledger.user,
            ledgerPasswordMatches: ledger.password === ${JSON.stringify(credentials.password)},
            sslKeys: Object.keys(ssl).sort(),
            sslFrozen: Object.isFrozen(ssl),
            rejectUnauthorized: ssl.rejectUnauthorized,
            hasCa: Object.hasOwn(ssl, 'ca'),
            caMatches: Object.hasOwn(ssl, 'ca') ? ssl.ca === ${JSON.stringify(syntheticCaPem)} : false,
            hasServername: Object.hasOwn(ssl, 'servername'),
            servername: ssl.servername ?? null,
            checkServerIdentityType: typeof ssl.checkServerIdentity,
            identityAcceptsMatch: ssl.checkServerIdentity('connection-ledger', { subjectaltname: matchSan }) === undefined,
            identityRefusesWrong: ssl.checkServerIdentity('connection-ledger', { subjectaltname: wrongSan }) instanceof Error,
            identityRefusesRelay: ssl.checkServerIdentity('connection-ledger', { subjectaltname: 'DNS:connection-ledger' }) instanceof Error,
            terminalType: typeof terminal,
            terminalKeys: Object.keys(terminal).sort(),
            terminalFrozen: Object.isFrozen(terminal),
            terminalHost: terminal.host,
            terminalPort: terminal.port,
            hasUnexpectedMetadata: hasUnexpected(ctx) || hasUnexpected(ctx.connections)
              || hasUnexpected(ledger) || hasUnexpected(ssl) || hasUnexpected(terminal),
          })
        }`
      : `(_request, ctx) => {
          const connections = ctx.connections as Record<string, unknown>
          const unexpectedKeys = ['migrations', 'migration', 'caBundleFile', 'url', 'serverName', 'tls']
          const hasUnexpected = (value: unknown) => typeof value === 'object' && value !== null
            && unexpectedKeys.some(key => key in value)
          return Response.json({
            secrets: Object.keys(ctx.secrets),
            connections: Object.keys(ctx.connections).sort(),
            connectionsFrozen: Object.isFrozen(ctx.connections),
            ledgerType: typeof connections.ledger,
            terminalType: typeof connections.terminal,
            hasUnexpectedMetadata: hasUnexpected(ctx) || hasUnexpected(ctx.connections),
          })
        }`
    await build({
      stdin: {
        contents: binding + `\nexport default defineFunction(${JSON.stringify(name)}, ${handler})`,
        loader: 'ts', resolveDir: clientPackage,
      },
      bundle: true, platform: 'node', target: 'node24', format: 'esm',
      outfile: join(bundle, 'functions', name + '.mjs'),
    })
  }
  const manifest = {
    declarationDigest: 'e'.repeat(64), serviceId: 'reference-connections',
    preview: { page: '/' }, staticOutput: 'web',
    connections: { ledger: { kind: 'postgres' }, terminal: { kind: 'tcp' }, unused: { kind: 'tcp' } },
    functions: Object.entries(functions).map(([id, { secrets, connections }]) => ({
      id, secrets, connections, entry: 'functions/' + id + '.mjs', timeoutSeconds: 5, bodyBytes: 1024,
      concurrency: { perCaller: 1, total: 2 },
    })),
    functionProducts: { listed: [], unlisted: [] },
  }
  await writeFile(join(bundle, 'manifest.json'), JSON.stringify(manifest))
  await writeFile(join(bundle, 'web/index.html'), 'connections fixture')
  const digest = await bundleDigest(bundle)

  const assertRedactedProblem = (problem, { label, authority, canaries }) => {
    assert.equal(problem.code, 'ledger.unavailable', `${label}: redact code`)
    const serializedProblem = JSON.stringify(problem)
    assert.equal(canaries.some(value => serializedProblem.includes(value)), false,
      `${label}: compiled FunctionProblem must redact postgres password variants and author-built URL`)
    assert.ok(typeof problem.detail === 'string'
      && problem.detail.startsWith(`compiled diagnostic postgresql://[redacted]@${authority}/`)
      && problem.detail.endsWith(' [redacted] [redacted] [redacted]'),
    `${label}: FunctionProblem detail must redact credentials while keeping ordinary text`)
    assert.ok(typeof problem.context === 'string'
      && problem.context.startsWith(`compiled diagnostic postgresql://[redacted]@${authority}/`)
      && problem.context.endsWith(' [redacted] [redacted] [redacted]'),
    `${label}: FunctionProblem extras must redact credentials while keeping ordinary text`)
  }
  const door = await startSession({ manifest, person: signedIn })
  t.after(door.close)
  const cases = [
    ['dns without ca', upstreamDnsHost, undefined, `DNS:${upstreamDnsHost}`, `DNS:other.${upstreamDnsHost}`, true],
    ['dns with public ca', upstreamDnsHost, syntheticCaPem, `DNS:${upstreamDnsHost}`, `DNS:other.${upstreamDnsHost}`, true],
    ['ipv4 without ca', allowedIpv4, undefined, `IP Address:${allowedIpv4}`, `IP Address:${otherIpv4}`, false],
    ['ipv4 with public ca', allowedIpv4, syntheticCaPem, `IP Address:${allowedIpv4}`, `IP Address:${otherIpv4}`, false],
    ['ipv6 without ca', allowedIpv6, undefined, `IP Address:${allowedIpv6}`, `IP Address:${otherIpv6}`, false],
    ['ipv6 with public ca', allowedIpv6, syntheticCaPem, `IP Address:${allowedIpv6}`, `IP Address:${otherIpv6}`, false],
  ]
  let deployedIpWithCaListed
  let deployedIpWithCaUnlisted
  let deployedDnsWithCaListed
  for (const [index, [label, serverName, caBundle, matchSan, wrongSan, expectsServername]] of cases.entries()) {
    const caseRoot = join(root, 'case-' + index)
    const connectionsDir = join(caseRoot, 'connections')
    const secretsDir = join(caseRoot, 'secrets')
    await mkdir(connectionsDir, { recursive: true })
    await mkdir(secretsDir, { recursive: true })
    const caBundleFile = join(secretsDir, 'connection-ledger-ca.pem')
    await writeFile(join(connectionsDir, 'ledger.json'), JSON.stringify({
      kind: 'postgres', host: 'connection-ledger', port: 15432, database: 'public records/#', serverName,
      ...(caBundle !== undefined && { caBundleFile }),
    }))
    await writeFile(join(connectionsDir, 'terminal.json'), JSON.stringify({
      kind: 'tcp', host: 'connection-terminal', port: 15432,
    }))
    await writeFile(join(connectionsDir, 'unused.json'), JSON.stringify({
      kind: 'tcp', host: 'connection-unused', port: 15432,
    }))
    await writeFile(join(secretsDir, 'connection-ledger'), JSON.stringify(credentials), { mode: 0o600 })
    if (caBundle !== undefined) {
      await writeFile(caBundleFile, caBundle, { mode: 0o644 })
    }
    const reference = await startHost(bundle, digest, {
      functionsPort: 0, pagesPort: 0, publicOrigin, productsUrl: door.productsUrl, connectionsDir, secretsDir,
      report: () => {},
    })
    try {
      const query = `?matchSan=${encodeURIComponent(matchSan)}&wrongSan=${encodeURIComponent(wrongSan)}`
      const listedResponse = await door.call(reference.functionsOrigin + '/api/functions/listed' + query, 'listed')
      const listedText = await listedResponse.text()
      assert.equal(listedResponse.status, 200, `${label}: listed`)
      const sslKeys = [
        ...(caBundle !== undefined ? ['ca'] : []),
        'checkServerIdentity',
        'rejectUnauthorized',
        ...(expectsServername ? ['servername'] : []),
      ].sort()
      const listed = JSON.parse(listedText)
      assert.deepEqual(listed, {
        secrets: [],
        connections: ['ledger', 'terminal'],
        connectionsFrozen: true,
        ledgerType: 'object',
        ledgerKeys: ['database', 'host', 'password', 'port', 'ssl', 'user'],
        ledgerFrozen: true,
        ledgerHost: 'connection-ledger',
        ledgerPort: 15432,
        ledgerDatabase: 'public records/#',
        ledgerUser: credentials.user,
        ledgerPasswordMatches: true,
        sslKeys,
        sslFrozen: true,
        rejectUnauthorized: true,
        hasCa: caBundle !== undefined,
        caMatches: caBundle !== undefined,
        hasServername: expectsServername,
        servername: expectsServername ? serverName : null,
        checkServerIdentityType: 'function',
        identityAcceptsMatch: true,
        identityRefusesWrong: true,
        identityRefusesRelay: true,
        terminalType: 'object',
        terminalKeys: ['host', 'port'],
        terminalFrozen: true,
        terminalHost: 'connection-terminal',
        terminalPort: 15432,
        hasUnexpectedMetadata: false,
      }, `${label}: listed`)

      const unlistedResponse = await door.call(reference.functionsOrigin + '/api/functions/unlisted', 'unlisted')
      const unlistedText = await unlistedResponse.text()
      assert.equal(unlistedResponse.status, 200, `${label}: unlisted`)
      const unlisted = JSON.parse(unlistedText)
      assert.deepEqual(unlisted, {
        secrets: [],
        connections: [],
        connectionsFrozen: true,
        ledgerType: 'undefined',
        terminalType: 'undefined',
        hasUnexpectedMetadata: false,
      }, `${label}: unlisted`)
      if (label === 'ipv4 with public ca') {
        deployedIpWithCaListed = listed
        deployedIpWithCaUnlisted = unlisted
      }
      if (label === 'dns with public ca') {
        deployedDnsWithCaListed = listed
        const lines = []
        const mock = t.mock.method(console, 'error', line => lines.push(JSON.parse(line)))
        try {
          const redactResponse = await door.call(reference.functionsOrigin + '/api/functions/listed?probe=redact', 'listed')
          const redactText = await redactResponse.text()
          assert.equal(redactResponse.status, 422, `${label}: redact`)
          const problem = JSON.parse(redactText)
          assert.equal(lines.length, 1, `${label}: redact log count`)
          assert.equal(lines[0].function, 'listed', `${label}: redact log function`)
          assert.equal(lines[0].level, 'warn', `${label}: redact log level`)
          assert.ok(lines[0].message === 'compiled diagnostic [redacted] [redacted] [redacted] [redacted]',
            `${label}: compiled binding logs must redact postgres password variants and author-built URL`)
          assertRedactedProblem(problem, {
            label,
            authority: 'connection-ledger:15432',
            canaries: [credentials.password, encodedPassword, doubleEncodedPassword, authorUrl],
          })
        } finally {
          mock.mock.restore()
        }
      }
    } finally {
      await reference.close()
    }
  }

  assert.ok(deployedIpWithCaListed && deployedIpWithCaUnlisted && deployedDnsWithCaListed,
    'deployed connection cases must populate parity reference shapes')
  const devLoopbackHost = new SocketAddress().address
  const devDatabase = 'dev_ledger'
  const devPostgresPort = 54321
  const devTcpPort = 3270
  const dev = await startDevConnectionsHost(t, {
    root, bundle, digest, manifest, door, credentials, caPem: syntheticCaPem,
    host: devLoopbackHost, postgresPort: devPostgresPort, tcpPort: devTcpPort, database: devDatabase,
  })
  const devQuery = `?matchSan=${encodeURIComponent(`IP Address:${devLoopbackHost}`)}&wrongSan=${encodeURIComponent(`IP Address:${otherIpv4}`)}`
  const devListedResponse = await door.call(dev.origin + '/functions/listed' + devQuery, 'listed', { headers: dev.headers })
  const devListedText = await devListedResponse.text()
  assert.equal(devListedResponse.status, 200, 'rstack dev: listed')
  const devListed = JSON.parse(devListedText)
  assert.ok(isDeepStrictEqual(devListed, {
    ...deployedIpWithCaListed,
    ledgerHost: devLoopbackHost,
    ledgerPort: devPostgresPort,
    ledgerDatabase: devDatabase,
    terminalHost: devLoopbackHost,
    terminalPort: devTcpPort,
  }), 'rstack dev and deployed IP-with-CA connection result must match')
  assert.ok(isDeepStrictEqual(deployedDnsWithCaListed.sslKeys, [...devListed.sslKeys, 'servername'].sort()),
    'deployed DNS-with-CA keeps servername beyond rstack dev')

  const devUnlistedResponse = await door.call(dev.origin + '/functions/unlisted', 'unlisted', { headers: dev.headers })
  const devUnlistedText = await devUnlistedResponse.text()
  assert.equal(devUnlistedResponse.status, 200, 'rstack dev: unlisted')
  assert.ok(isDeepStrictEqual(JSON.parse(devUnlistedText), deployedIpWithCaUnlisted),
    'rstack dev and deployed unlisted connections must match')

  const devLines = []
  const devMock = t.mock.method(console, 'error', line => devLines.push(String(line)))
  try {
    const devRedactResponse = await door.call(dev.origin + '/functions/listed?probe=redact', 'listed', { headers: dev.headers })
    const devRedactText = await devRedactResponse.text()
    assert.equal(devRedactResponse.status, 422, 'rstack dev: redact')
    const devProblem = JSON.parse(devRedactText)
    const devAuthorUrl = `postgresql://${encodeURIComponent(credentials.user)}:${encodedPassword}@${devLoopbackHost}:${devPostgresPort}/${encodeURIComponent(devDatabase)}`
    const devCanaries = [credentials.password, encodedPassword, doubleEncodedPassword, devAuthorUrl, syntheticCaPem]
    assert.equal(devLines.length, 1, 'rstack dev: redact log count')
    assert.equal(devCanaries.some(value => devLines[0].includes(value)), false,
      'rstack dev: compiled binding logs must redact postgres password variants, author-built URL and CA')
    const devExpectedLogTail = `compiled diagnostic postgresql://${encodeURIComponent(credentials.user)}:[redacted]@${devLoopbackHost}:${devPostgresPort}/${encodeURIComponent(devDatabase)} [redacted] [redacted] [redacted]`
    assert.equal(
      /^Function listed call [0-9a-f]{32} \[warn\]: /u.test(devLines[0])
        && devLines[0].endsWith(': ' + devExpectedLogTail),
      true,
      'rstack dev: compiled binding logs must redact credentials while keeping ordinary text',
    )
    assertRedactedProblem(devProblem, {
      label: 'rstack dev',
      authority: `${devLoopbackHost}:${devPostgresPort}`,
      canaries: devCanaries,
    })
  } finally {
    devMock.mock.restore()
  }
})

const path = name => '/api/functions/' + name

// A page call as Session's check sends it to the page listener.
function page(name, { headers = {}, body = application, signal } = {}) {
  return session.call(host.functionsOrigin + path(name), name, {
    headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body), signal,
  })
}

function coordinator(name, body = application, { signal } = {}) {
  return session.call(host.functionsOrigin + path(name), name, {
    headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), caller: coordinatorCaller, signal,
  })
}

test('a page calls assess-permit through Session\'s check', { skip }, async () => {
  const response = await page('assess-permit')
  assert.equal(response.status, 200)
  assert.match(response.headers.get('registry-call-id'), callIdShape)
  assert.deepEqual(await response.json(), { assessment: 'conditions' })
})

test('a pinned deployment retains one private listener, respects its budget and restarts', { skip }, async t => {
  const socketPath = join(scratch, 'host.sock')
  const digest = await bundleDigest(service.bundle)
  const manifestDigest = createHash('sha256').update(await readFile(join(service.bundle, 'manifest.json'))).digest('hex')
  const seen = []
  const open = () => startHost(service.bundle, digest, {
    pagesPort: 0, publicOrigin, productsUrl: session.productsUrl, functionsListen: 'unix:' + socketPath,
    declarationSha256: service.manifest.declarationDigest,
    manifestSha256: manifestDigest, report: outcome => seen.push(outcome),
  })
  const send = (name, timeout) => new Promise((resolve, reject) => {
    const headers = session.prepareCall(name, { 'content-type': 'application/json' }, coordinatorCaller)
    if (timeout) headers.set('registry-call-timeout', timeout)
    const call = request({
      socketPath, path: path(name), method: 'POST', headers: Object.fromEntries(headers),
      signal: AbortSignal.timeout(4_000),
    }, async response => {
      try {
        const chunks = []
        for await (const chunk of response) chunks.push(chunk)
        resolve({ status: response.statusCode, body: Buffer.concat(chunks).toString() })
      } catch (error) {
        reject(error)
      }
    })
    call.once('error', reject)
    call.end(JSON.stringify(application))
  })
  const first = await open()
  t.after(first.close)
  await assert.rejects(open(), /already serving/u)
  const logged = t.mock.method(console, 'error', () => {})
  // Even a gateway with a longer deadline cannot extend the manifest's one-second limit.
  const late = await send('slow-answer', '30000')
  assert.equal(late.status, 503)
  assert.equal(JSON.parse(late.body).code, 'function.timeout')
  assert.deepEqual(logged.mock.calls.map(call => JSON.parse(call.arguments[0]).message),
    ["The function did not answer by the call's deadline."])
  const accepted = await send('digest-application')
  assert.equal(accepted.status, 200)
  assert.match(JSON.parse(accepted.body).digest, /^sha256:[0-9a-f]{64}$/u)
  await first.close()
  const restarted = await open()
  t.after(restarted.close)
  assert.deepEqual(await send('digest-application'), accepted)
  assert.deepEqual(seen, [
    { function: 'slow-answer', caller: 'coordinator', status: 503 },
    { function: 'digest-application', caller: 'coordinator', status: 200 },
    { function: 'digest-application', caller: 'coordinator', status: 200 },
  ])
})

test('the Coordinator calls digest-application through Session’s check', { skip }, async () => {
  const response = await coordinator('digest-application')
  assert.equal(response.status, 200)
  assert.match((await response.json()).digest, /^sha256:[0-9a-f]{64}$/u)
})

// Which functions a page may call is Session's check to decide: it never gives a pass for a
// Coordinator-only function. The page listener trusts that check, so a call that reaches it
// runs whichever function of the bundle it names.
test('the page listener leaves the page caller check to Session', { skip }, async () => {
  const response = await page('digest-application')
  assert.equal(response.status, 200)
  assert.match((await response.json()).digest, /^sha256:[0-9a-f]{64}$/u)
})

test('a page call reaches BReg through the functions door with its pass, and a Coordinator call reaches no product', { skip }, async t => {
  const logged = t.mock.method(console, 'error', () => {})
  const before = breg.calls.length
  const response = await page('list-records', { headers: { authorization: person, cookie: 'session=browser' } })
  assert.equal(response.status, 200)
  assert.deepEqual(await response.json(), { count: 0 })
  // BReg sees the actor's own credential and profile, which the door swapped the pass for:
  // never the pass, nor the person's token the page's own request carried.
  assert.deepEqual(breg.calls.slice(before), [['GET', '/v1/records/licences', 'licence-officer', credential]])
  assert.deepEqual(session.refusals, [])

  // A Coordinator call carries no pass, so the function's client for permits has no one to act
  // as, and the function fails before it sends anything.
  const machine = await coordinator('list-records')
  assert.equal(machine.status, 500)
  const problem = await machine.json()
  assert.deepEqual([problem.code, problem.detail, problem.outcomeUnknown],
    ['function.failed', 'The function failed.', false])
  assert.equal(breg.calls.length, before + 1)
  const lines = logged.mock.calls.map(call => JSON.parse(call.arguments[0]))
  assert.deepEqual(lines.filter(line => line.level === 'error').map(line => [line.function, line.message]), [
    ['list-records', 'The function failed.'],
  ])
})

test('each call logs one outcome naming the function, its status and the caller kind', { skip }, async () => {
  outcomes.length = 0
  await page('assess-permit')
  await coordinator('digest-application')
  await page('digest-application')
  await page('unknown')
  assert.deepEqual(outcomes, [
    { function: 'assess-permit', caller: 'page', status: 200 },
    { function: 'digest-application', caller: 'coordinator', status: 200 },
    { function: 'digest-application', caller: 'page', status: 200 },
    { function: null, caller: 'page', status: 404 },
  ])
})

// The binding owns a call's deadline: the host sets no timer of its own. slow-answer and
// endless-answer each have a 1-second timeout in the plan, so Session's check gives them 1000
// ms. The other functions have 10 seconds. An answer before half of that ended at the function's
// own deadline, and a slow runner still has room.
const ownDeadline = 5_000
test('a handler that answers past its deadline gets 504 function.timeout in about its timeout, and the host keeps serving', { skip }, async t => {
  const logged = t.mock.method(console, 'error', () => {})
  const started = performance.now()
  const response = await page('slow-answer', { body: {} })
  const elapsed = performance.now() - started
  assert.equal(response.status, 504)
  const id = response.headers.get('registry-call-id')
  assert.match(id, callIdShape)
  const problem = await response.json()
  assert.deepEqual([problem.code, problem.traceId, problem.outcomeUnknown], ['function.timeout', id, false])
  assert.ok(elapsed >= 950 && elapsed < ownDeadline, String(elapsed))
  assert.equal((await page('assess-permit')).status, 200)
  const lines = logged.mock.calls.map(call => JSON.parse(call.arguments[0]))
  assert.deepEqual(lines.map(line => [line.function, line.callId, line.level, line.message]),
    [['slow-answer', id, 'error', 'The function did not answer by the call\'s deadline.']])
})

// Once the first bytes have reached the caller, the status is final. At the deadline
// the binding cuts the body and both callers must see an incomplete transfer.
test('a handler whose answer body never ends is cut at its deadline', { skip }, async t => {
  const calls = [
    ['page', signal => page('endless-answer', { body: {}, signal })],
    ['Coordinator', signal => coordinator('endless-answer', {}, { signal })],
  ]
  for (const [caller, send] of calls) {
    await t.test(caller, async t => {
      const logged = t.mock.method(console, 'error', () => {})
      t.after(() => globalThis.referenceEndAnswer?.())
      const started = performance.now()
      const response = await send(AbortSignal.timeout(30_000))
      assert.equal(response.status, 200)
      const id = response.headers.get('registry-call-id')
      assert.match(id, callIdShape)
      assert.equal(response.headers.get('retry-after'), null)
      const chunks = []
      await assert.rejects(async () => {
        for await (const chunk of response.body) chunks.push(chunk)
      }, TypeError)
      const elapsed = performance.now() - started
      assert.equal(Buffer.concat(chunks).toString(), 'started')
      assert.ok(elapsed >= 950 && elapsed < ownDeadline, String(elapsed))
      const lines = logged.mock.calls.map(call => JSON.parse(call.arguments[0]))
      assert.deepEqual(lines.map(line => [line.function, line.callId, line.level, line.message]),
        [['endless-answer', id, 'error', "The function's answer did not end by the call's deadline."]])
    })
  }
  assert.equal((await page('assess-permit')).status, 200)
})

test('the deployed host charges a slow upload to the function deadline before invoking the handler', { skip }, async t => {
  let finished = false
  let finish
  const body = new ReadableStream({
    start(controller) {
      controller.enqueue(Buffer.from('{'))
      finish = setTimeout(() => {
        finished = true
        controller.enqueue(Buffer.from('}'))
        controller.close()
      }, 1_500)
    },
    cancel() { clearTimeout(finish) },
  })
  t.after(() => {
    clearTimeout(finish)
    globalThis.referenceEndAnswer?.()
  })
  const response = await session.call(host.functionsOrigin + path('endless-answer'), 'endless-answer', {
    body, signal: AbortSignal.timeout(4_000),
  })
  const problem = await response.json()
  assert.equal(response.status, 504)
  assert.match(response.headers.get('registry-call-id'), callIdShape)
  assert.deepEqual([problem.code, problem.traceId, problem.outcomeUnknown, finished, globalThis.referenceEndAnswer], [
    'function.timeout', response.headers.get('registry-call-id'), false, false, undefined,
  ])
  assert.equal((await page('assess-permit')).status, 200)
})

test('a call declined by the host gives back its Session pass slot while the admitted call stays live', { skip }, async () => {
  const bundle = await mkdtemp(join(scratch, 'release-declined-'))
  await cp(service.bundle, bundle, { recursive: true })
  const manifest = structuredClone(service.manifest)
  const name = 'endless-answer'
  Object.assign(manifest.functions.find(item => item.id === name), {
    timeoutSeconds: 10, concurrency: { perCaller: 1, total: 2 },
  })
  await writeFile(join(bundle, 'manifest.json'), JSON.stringify(manifest))
  const { createCallPasses } = await import(pathToFileURL(join(clientPackage, 'preview', 'call-pass.mjs')).href)
  const passes = createCallPasses({ limit: 2 })
  const minted = []
  const admission = await startSession({
    manifest, breg: breg.origin, credential, person: signedIn,
    passes: { ...passes, mint(entry) {
      const pass = passes.mint(entry)
      if (pass) minted.push(pass)
      return pass
    } },
  })
  const limited = await startHost(bundle, await bundleDigest(bundle), {
    functionsPort: 0, pagesPort: 0, publicOrigin, productsUrl: admission.productsUrl, report: () => {},
  })
  const send = () => admission.call(limited.functionsOrigin + path(name), name, { body: '{}' })
  const held = send()
  async function until(condition) {
    const end = performance.now() + 30_000
    while (!condition() && performance.now() < end) await delay(10)
    return Boolean(condition())
  }
  try {
    assert.equal(await until(() => globalThis.referenceEndAnswer), true, 'the admitted handler has started')
    const refused = await send()
    assert.equal(refused.status, 503)
    assert.equal((await refused.json()).code, 'function.not-started')
    assert.equal(minted.length, 2)
    assert.equal(await until(() => !passes.find(minted[1])), true, 'the declined call must release its Session slot')
    assert.equal(Boolean(passes.find(minted[0])), true, 'the admitted call must keep its Session slot')
    const admittedAgain = await send()
    assert.equal(admittedAgain.status, 503)
    await admittedAgain.body?.cancel()
    assert.equal(minted.length, 3, 'Session must admit another call without waiting for the active one')
  } finally {
    globalThis.referenceEndAnswer?.()
    for (const pass of minted) admission.passes.end(pass)
    await (await held).text()
    await limited.close()
    await admission.close()
  }
})

test('a body past the manifest limit is 413 function.body-too-large before a page or Coordinator handler runs', { skip }, async () => {
  const { bodyBytes } = service.manifest.functions.find(item => item.id === 'list-records')
  const before = breg.calls.length
  const body = { pad: 'x'.repeat(bodyBytes - JSON.stringify({ pad: '' }).length) }
  assert.equal((await page('list-records', { body })).status, 200)
  const oversized = { pad: body.pad.replace('x', 'é') }
  for (const response of [await page('list-records', { body: oversized }), await coordinator('list-records', oversized)]) {
    const callId = response.headers.get('registry-call-id')
    assert.match(callId, callIdShape)
    assert.equal(response.status, 413)
    assert.equal(response.headers.get('content-type'), 'application/problem+json')
    assert.deepEqual(await response.json(), {
      type: 'https://id.registrystack.org/problems/registry-platform/function/body-too-large',
      title: 'Function body too large',
      status: 413,
      code: 'function.body-too-large',
      detail: 'The request body exceeds the function limit.',
      traceId: callId,
      outcomeUnknown: false,
    })
  }
  assert.equal(breg.calls.length, before + 1)
})

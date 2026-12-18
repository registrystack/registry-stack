// Stage the browser profiles' inputs into a temporary directory and check what
// the runner relies on: the issuer's roles come from the preview's own
// service.yaml, and the Casework relays keep the function host's namespace
// apart from the products'. REFERENCE_YAML_MODULE names the yaml package
// entry point, as for the other recipe tests.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash, createPrivateKey, createPublicKey } from 'node:crypto'
import {
  chmodSync, cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { packageConnectionMigrations } from '../../../../clients/typescript/preview/migrations.mjs'
import {
  allowedFunctionHostRoutes, allowedGatewayRegistryRoutes, functionHostRoutes, gatewayRegistrySocket, relayRoutes,
  socketRoutes,
} from './function-host-routes.mjs'
import { staffTokensToFunctionHost } from './routes.mjs'
import { registrarOnly } from './claim-config.mjs'
import { businessStreamNames } from './service-bundle.mjs'
import { sessionStoreBlockFindings, sessionStoreFindings } from './session-store-inputs.mjs'

const recipe = fileURLToPath(new URL('../', import.meta.url))
const preview = fileURLToPath(new URL('../../../../products/platform/examples/service-previews/business-registration/',
  import.meta.url))
const cluster = join(recipe, '../../helm/registry-stack/tests/cluster')
const reviewedSource = fileURLToPath(new URL('../../../../products/breg/acceptance/reviewed-evidence-journey/',
  import.meta.url))
const yamlModule = process.env.REFERENCE_YAML_MODULE
const adminInput = 'connections-admin/admin-database-url'
const mappedLedger = {
  host: 'ledger.example.test', port: 5432, database: 'ledger', credentialRef: 'secret:file/ledger-db',
}
const mappedStore = {
  host: 'store.example.test', port: 5432, database: 'store', credentialRef: 'secret:file/store-db',
}

function inputRoot(t, profile) {
  const root = mkdtempSync(join(tmpdir(), `reference-${profile}-inputs-`))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return root
}

async function stagePreview(root, { chartReview, claim, ledger }) {
  const { parse, stringify } = await import(pathToFileURL(yamlModule))
  for (const dir of ['app-tls', 'issuer-tls', 'postgres/schema', 'trust', 'browser-passwords', 'session/secrets',
    'session/audit', 'breg/audit', 'breg/runtime', 'casework/audit', 'casework/runtime', 'casework/project',
    'thunderid/bootstrap-secrets', 'thunderid/secrets', 'gateway', 'gateway-checked', 'relay']) {
    mkdirSync(join(root, dir), { recursive: true })
  }
  writeFileSync(join(root, 'trust/postgres-ca.pem'), 'synthetic CA\n')
  const copy = join(root, ledger ? 'preview' : 'chart-preview')
  const project = join(chartReview || claim || ledger ? copy : preview, 'project')
  const flags = claim ? ['--claim'] : []
  if (chartReview || claim || ledger) {
    cpSync(preview, copy, {
      recursive: true, filter: path => path !== join(preview, 'node_modules'),
    })
    const prepared = spawnSync('node', [join(recipe, 'tests/claim-config.mjs'), yamlModule, copy, ...flags])
    assert.equal(prepared.status, 0, 'Could not prepare the preview declaration.')
  }
  if (ledger || claim) {
    // Run just the BReg proof's preview preparation, before export or any live services.
    const proof = spawnSync(process.execPath, [join(recipe, 'tests/stage-breg-preview.mjs'), yamlModule, copy, root, ...flags])
    assert.equal(proof.status, 0, 'Could not stage the BReg proof preview.')
  }
  if (ledger && !ledger.provided) {
    // A mapped ledger maps the proof's connection named store too.
    const mapping = parse(readFileSync(join(root, 'connections.yaml'), 'utf8'))
    mapping.connections.ledger = ledger
    mapping.connections.store = mappedStore
    writeFileSync(join(root, 'connections.yaml'), stringify(mapping))
  }
  return project
}

function prepareInputs(profile, root, project, claim, bundle = '') {
  return spawnSync('node', [join(recipe, 'tests/prepare-inputs.mjs'), profile, root, yamlModule,
    project, bundle, ...(claim ? ['--claim'] : [])], { encoding: 'utf8' })
}

// A synthetic exported bundle: only manifest.json, the file the renderer reads.
function exportedBundle(root, manifest) {
  const bundle = join(root, 'bundle')
  mkdirSync(bundle)
  writeFileSync(join(bundle, 'manifest.json'), JSON.stringify({ functions: [], connections: {}, ...manifest }))
  return bundle
}

async function stage(t, profile, { chartReview = false, claim = false, ledger, root = inputRoot(t, profile) } = {}) {
  const { parse } = await import(pathToFileURL(yamlModule))
  const project = await stagePreview(root, { chartReview, claim, ledger })
  const staged = prepareInputs(profile, root, project, claim)
  assert.equal(staged.status, 0, 'Could not stage the reference inputs.')
  assert.ok(!staged.stdout && !staged.stderr, 'Input preparation must be silent.')
  if (!ledger) assert.equal(existsSync(join(root, adminInput)), false, profile)
  if (chartReview) {
    const review = spawnSync('node', [join(cluster, 'prepare-review.mjs'), yamlModule, recipe, reviewedSource,
      project, root], { encoding: 'utf8' })
    assert.equal(review.status, 0, review.stderr)
  }
  const read = (path, decode = parse) => decode(readFileSync(join(root, path), 'utf8'))
  read.root = root
  return read
}

test('each reference run keeps a dedicated ES256 call-context key in Session secrets', {
  skip: !yamlModule,
}, async t => {
  const keys = []
  for (const [profile, options] of [
    ['breg'], ['breg', { claim: true }], ['coordinator'], ['casework'], ['casework', { chartReview: true }],
  ]) {
    const read = await stage(t, profile, options)
    const session = read('session.yaml')
    assert.ok(session.callContext?.signingKeyRef === 'secret:file/call-context.jwk')
    const path = 'session/secrets/call-context.jwk'
    assert.equal(statSync(join(read.root, path)).mode & 0o777, 0o600)
    const key = read(path, JSON.parse)
    assert.ok(key.kty === 'EC' && key.crv === 'P-256' && key.alg === 'ES256')
    assert.ok(typeof key.kid === 'string' && key.kid.trim())
    const signer = createPrivateKey({ key, format: 'jwk' })
    assert.ok(!keys.some(previous => signer.equals(previous)), 'Each run needs a fresh key.')
    keys.push(signer)
    const publicKey = createPublicKey(signer)
    for (const file of readdirSync(read.root, { recursive: true })) {
      if (file === path || !statSync(join(read.root, file)).isFile()) continue
      const bytes = readFileSync(join(read.root, file))
      assert.ok(!bytes.includes(key.d), 'Private key material escaped the Session secret.')
      if (file.endsWith('.jwks.json')) {
        for (const other of JSON.parse(bytes).keys) {
          assert.ok(!publicKey.equals(createPublicKey({ key: other, format: 'jwk' })))
        }
      }
    }
  }
})

test('each reference run stages fresh Session database inputs for the shared init script', {
  skip: !yamlModule,
}, async t => {
  const seen = []
  const blocks = []
  for (const [profile, options] of [
    ['breg'], ['breg', { claim: true }], ['coordinator'], ['casework'], ['casework', { chartReview: true }],
  ]) {
    const root = inputRoot(t, profile)
    const read = await stage(t, profile, { ...options, root })
    assert.deepEqual(sessionStoreFindings(root), [], profile)
    blocks.push([[profile, ...Object.keys(options ?? {})].join(' '), sessionStoreBlockFindings(read('session.yaml'))])
    for (const path of ['session/secrets/sealing-key', 'postgres/session-migration-password',
      'postgres/session-runtime-password']) {
      const value = readFileSync(join(root, path))
      assert.ok(!seen.some(previous => previous.equals(value)), `Each run needs a fresh ${path}.`)
      seen.push(value)
    }
  }
  // Every staged runtime file at once, the chart's included, so one profile hides no other.
  assert.deepEqual(Object.fromEntries(blocks), Object.fromEntries(blocks.map(([profile]) => [profile, []])))
})

test('the claim run gives BReg a verifier for the Session call-context key', { skip: !yamlModule }, async t => {
  const read = await stage(t, 'breg', { claim: true })
  const verifier = {
    trustDomain: read('session.yaml').publicOrigin,
    jwksSource: { type: 'static', documentRef: 'secret:file/call-context-jwks' },
  }
  for (const path of ['breg/admin/runtime.yaml', 'breg/identity-runtime.yaml', 'breg/rehearsal/runtime.yaml']) {
    assert.deepEqual(read(path).authentication.callContext, verifier, path)
  }
  const signing = read('session/secrets/call-context.jwk', JSON.parse)
  const signer = createPublicKey(createPrivateKey({ key: signing, format: 'jwk' }))
  for (const area of ['admin', 'rehearsal']) {
    const path = `breg/${area}/secrets/call-context-jwks`
    assert.equal(statSync(join(read.root, path)).mode & 0o777, 0o600, path)
    const { keys } = read(path, JSON.parse)
    assert.equal(keys.length, 1, path)
    const [key] = keys
    assert.ok(!('d' in key), 'The verifier copy holds only the public half.')
    assert.ok(key.kid === signing.kid && key.alg === 'ES256' && key.use === 'sig', path)
    assert.ok(createPublicKey({ key, format: 'jwk' }).equals(signer), path)
  }
  const plain = await stage(t, 'breg')
  assert.equal(plain('breg/admin/runtime.yaml').authentication.callContext, undefined)
  assert.equal(existsSync(join(plain.root, 'breg/admin/secrets/call-context-jwks')), false)
})

test('the Session database check names each unsafe input without its value', { skip: !yamlModule }, async t => {
  const root = inputRoot(t, 'breg')
  await stage(t, 'breg', { root })
  assert.deepEqual(sessionStoreFindings(root), [])
  const key = join(root, 'session/secrets/sealing-key')
  const sealingKey = readFileSync(key)
  const leak = join(root, 'breg/admin/secrets/leak')
  // Each change breaks one input and finds exactly that; restoring it finds nothing.
  for (const [path, finding, change] of [
    ['session/secrets/sealing-key', 'is not an owner-only file', file => chmodSync(file, 0o640)],
    ['session/secrets/sealing-key', 'is not 32 raw bytes', file => writeFileSync(file, sealingKey.subarray(1))],
    ['session/secrets/runtime-database-url', 'does not sign in as session_runtime to the session database',
      file => writeFileSync(file, readFileSync(file, 'utf8').replace('session_runtime:', 'session_migration:'))],
    ['session/secrets/database-ca', 'is not the database CA', file => writeFileSync(file, 'another CA\n')],
  ]) {
    const file = join(root, path)
    const bytes = readFileSync(file)
    change(file)
    assert.deepEqual(sessionStoreFindings(root), [path + ' ' + finding])
    writeFileSync(file, bytes)
    chmodSync(file, 0o600)
  }
  writeFileSync(leak, sealingKey)
  assert.deepEqual(sessionStoreFindings(root), ['breg/admin/secrets/leak copies a Session database secret'])
  rmSync(leak)
  assert.deepEqual(sessionStoreFindings(root), [])
})

test('the issuer roles come from the preview service, never a recipe copy', { skip: !yamlModule }, async t => {
  const { parse } = await import(pathToFileURL(yamlModule))
  assert.equal(existsSync(join(recipe, 'service.yaml')), false, 'The recipe keeps no copy of the service roles.')
  const service = parse(readFileSync(join(preview, 'service.yaml'), 'utf8'))
  registrarOnly(service)
  const { roles } = service
  const read = await stage(t, 'breg')
  assert.deepEqual(read('service.yaml').roles, roles)
  const casework = (await stage(t, 'casework'))('service.yaml').roles
  assert.deepEqual(casework.registrar, roles.registrar)
  assert.deepEqual(Object.keys(casework).filter(name => !(name in roles)).sort(),
    ['casework-administrator', 'casework-requester', 'casework-staff'])
})

test('the BReg and Coordinator variants stage only the registrar declaration', {
  skip: !yamlModule,
}, async t => {
  const { parse } = await import(pathToFileURL(yamlModule))
  const original = parse(readFileSync(join(preview, 'service.yaml'), 'utf8'))
  assert.equal(original.connections, undefined)
  assert.equal(original.functions['register-business'].connections, undefined)
  registrarOnly(original)
  for (const profile of ['breg', 'coordinator']) {
    const read = await stage(t, profile)
    assert.deepEqual(read('service.yaml'), original, profile)
  }
})

test('the staged stream fixtures use the registrar and only late calls reach businesses', {
  skip: !yamlModule,
}, async t => {
  const read = await stage(t, 'breg', { ledger: { provided: true } })
  const service = read('service.yaml')
  assert.deepEqual(service, read('preview/service.yaml'))
  const { 'register-business': registration, ...streams } = service.functions
  assert.deepEqual(registration.connections, ['ledger', 'store'])

  // First byte, idle and total seconds. An omitted stream keeps the whole-answer timeout.
  const clocks = {
    'large-download': [10],
    'endless-answer': [1],
    'disconnect-stream': [10, 30, 60],
    'sse-answer': [2, 30, 60],
    'silent-stream': [1, 2, 4],
    'idle-stream': [1, 2, 4],
    'total-stream': [1, 4, 2],
    'late-product-stream': [1, 4, 5],
    'late-product-stream-opt-in': [1, 4, 5],
  }
  assert.deepEqual(Object.keys(streams).sort(), Object.keys(clocks).sort())
  const { entries } = read('session.yaml').functions
  assert.deepEqual(Object.keys(entries).sort(), Object.keys(service.functions).sort())
  for (const [name, entry] of Object.entries(entries)) {
    assert.equal(entry.prefix, '/api/functions/' + name)
    assert.deepEqual(entry.callers, { page: { signIns: ['registrar'] } }, name)
  }
  for (const [name, [timeoutSeconds, idleSeconds, maximumSeconds]] of Object.entries(clocks)) {
    const late = name === 'late-product-stream' || name === 'late-product-stream-opt-in'
    assert.deepEqual(streams[name], {
      callers: { page: { roles: ['registrar'] } },
      ...(late && { asCaller: ['businesses'] }),
      limits: {
        timeoutSeconds, bodyBytes: 1_048_576,
        concurrency: name === 'disconnect-stream' ? { perCaller: 1, total: 1 } : { perCaller: 8, total: 32 },
        ...(idleSeconds && { stream: { idleSeconds, maximumSeconds, productCalls: name === 'late-product-stream-opt-in' } }),
      },
    }, name)
    const source = read(`preview/functions/${name}/index.ts`, text => text)
    assert.ok(source.includes(`defineFunction('${name}',`), name)
    if (late) assert.ok(source.includes("ctx.asCaller.businesses.list('business', { accessProfile: 'business-registrar' })"), name)
  }
})

test('the BReg proof rejects an extra page route alongside the stream fixtures', { skip: !yamlModule }, async t => {
  const { parse, stringify } = await import(pathToFileURL(yamlModule))
  const root = inputRoot(t, 'breg')
  const project = await stagePreview(root, { ledger: { provided: true } })
  const path = join(project, '..', 'service.yaml')
  const service = parse(readFileSync(path, 'utf8'))
  service.functions['extra-stream'] = { callers: { page: { roles: ['registrar'] } } }
  writeFileSync(path, stringify(service))
  const staged = prepareInputs('breg', root, project)
  assert.equal(staged.status, 1)
  assert.ok(staged.stderr.includes('Error: session.yaml must forward exactly the declared browser functions: ' +
    'declared but not forwarded: /api/functions/extra-stream\n'))
})

test('the BReg proof binds register-business to one migrated PostgreSQL ledger', {
  skip: !yamlModule,
}, async t => {
  const root = inputRoot(t, 'breg')
  const read = await stage(t, 'breg', { root, ledger: { provided: true } })
  const service = read('preview/service.yaml')
  assert.equal(service.connections?.ledger?.kind, 'postgres')
  assert.deepEqual(Object.keys(service.connections), ['ledger', 'store'])
  assert.deepEqual(read('connections.yaml').connections, { ledger: { provided: true }, store: { provided: true } })
  assert.deepEqual(service.functions['register-business'].connections, ['ledger', 'store'])
  assert.equal(service.functions['register-business'].limits.timeoutSeconds, 22)
  const { kind, migrations } = service.connections.ledger
  assert.equal(typeof migrations, 'string')
  const workspace = realpathSync(join(root, 'preview'))
  const directory = join(workspace, migrations)
  const files = readdirSync(directory)
  assert.equal(files.length, 1)
  const bundle = join(root, 'bundle')
  mkdirSync(bundle)
  const connections = { ledger: { kind, migrations: { directory, files } } }
  const manifest = await packageConnectionMigrations(connections, workspace, bundle)
  const packaged = manifest.ledger.migrations
  assert.deepEqual(readdirSync(join(bundle, packaged.directory)), files)
  assert.deepEqual(packaged.files, files)
  const sql = readFileSync(join(bundle, packaged.directory, files[0]), 'utf8')
  assert.ok(sql === readFileSync(join(directory, files[0]), 'utf8'))
  const table = sql.match(/\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?([\w."]+)/iu)?.[1]
  assert.ok(table, 'The migration must create a table.')
  const handler = read('preview/functions/register-business/index.ts', text => text)
  assert.ok(handler.includes('/__reference-timeout/'))
  assert.ok(handler.includes("import postgres from 'postgres'"))
  const recipeLock = JSON.parse(readFileSync(join(recipe, 'package-lock.json'), 'utf8'))
  const { dev, ...driver } = recipeLock.packages['node_modules/postgres']
  const lock = read('preview/package-lock.json', JSON.parse)
  assert.deepEqual(lock.packages['node_modules/postgres'], driver)
  assert.equal(lock.packages[''].dependencies.postgres, driver.version)
  assert.equal(read('preview/package.json', JSON.parse).dependencies.postgres, driver.version)
  assert.ok(/\(\s*ctx\.connections\.ledger\s*\)/u.test(handler), 'The handler must pass the ledger to its driver.')
  assert.ok(handler.match(/\binsert\s+into\s+([\w."]+)/iu)?.[1] === table, 'The handler must write to the migrated table.')
  assert.match(sql, /record_id uuid primary key/iu)
  assert.match(handler, /values \(\$\{recordId\}\) on conflict \(record_id\) do nothing/iu)
  const person = handler.indexOf("if (ctx.caller.kind !== 'person')")
  const invoke = handler.indexOf("await businesses.invoke('register-business'")
  const result = handler.indexOf('if (!recordId) throw')
  const write = handler.indexOf('postgres(ctx.connections.ledger)')
  assert.ok(person >= 0 && person < invoke && invoke < result && result < write && write < handler.indexOf('return { recordId }'))
  assert.match(handler, /finally \{\s*await sql\.end\(\)/u)
})

test('the BReg proof declares a service store beside a provided connection named store', {
  skip: !yamlModule,
}, async t => {
  const read = await stage(t, 'breg', { ledger: { provided: true } })
  const service = read('preview/service.yaml')
  assert.deepEqual(service.store, { collections: ['notes'] })
  assert.deepEqual(service.connections.store, { kind: 'postgres' })
  const registration = service.functions['register-business']
  assert.deepEqual(registration.store, ['notes'])
  const handler = read('preview/functions/register-business/index.ts', text => text)
  // Registration puts the entry once, after its ledger write, and keeps it on replay.
  const ledgerWrite = handler.indexOf('postgres(ctx.connections.ledger)')
  const put = handler.indexOf('await ctx.store.notes.put(recordId, { recordId }, { ifAbsent: true })')
  assert.ok(ledgerWrite >= 0 && ledgerWrite < put && put < handler.indexOf('return { recordId }'))
  // The probe reads the entry and the store connection's database, before any registration work.
  const probe = handler.indexOf("const storeProbe = '/api/functions/register-business/__reference-store/'")
  assert.ok(probe >= 0 && probe < handler.indexOf("if (ctx.caller.kind !== 'person')"))
  assert.ok(handler.includes('postgres(ctx.connections.store)'))
  assert.ok(handler.includes('await ctx.store.notes.get('))
})

test('only a provided ledger gets a separate owner-only administrator input', { skip: !yamlModule }, async t => {
  const root = inputRoot(t, 'breg')
  await stage(t, 'breg', { root, ledger: { provided: true } })
  const admin = join(root, adminInput)
  const info = lstatSync(admin, { throwIfNoEntry: false })
  assert.ok(info?.isFile(), 'A provided connection requires a dedicated administrator file.')
  assert.equal(info.mode & 0o777, 0o600)
  assert.equal(info.nlink, 1)
  assert.ok(info.size > 0 && readFileSync(admin).equals(readFileSync(join(root, 'breg/admin/secrets/admin-database-url'))),
    'The provisioner needs its own copy of the administrator URL.')
})

test('a mapped ledger needs no administrator input', { skip: !yamlModule }, async t => {
  const root = inputRoot(t, 'breg')
  await stage(t, 'breg', { root, ledger: mappedLedger })
  assert.equal(existsSync(join(root, adminInput)), false)
})

test('a store as the only provided database gets the administrator input before render', {
  skip: !yamlModule,
}, async t => {
  const root = inputRoot(t, 'breg')
  const project = await stagePreview(root, {})
  writeFileSync(join(root, 'connections.yaml'), readFileSync(join(recipe, 'connections.yaml')))
  const bundle = exportedBundle(root, { store: { collections: ['cursors'] } })
  const staged = prepareInputs('breg', root, project, false, bundle)
  assert.equal(staged.status, 0, staged.stderr)
  const admin = join(root, adminInput)
  const info = lstatSync(admin, { throwIfNoEntry: false })
  assert.ok(info?.isFile(), 'The service store requires the dedicated administrator file.')
  assert.equal(info.mode & 0o777, 0o600)
  assert.equal(lstatSync(join(root, 'connections-admin')).mode & 0o777, 0o700)
  assert.ok(readFileSync(admin).equals(readFileSync(join(root, 'breg/admin/secrets/admin-database-url'))))
  // The runner stages from the exported bundle, then renders.
  const runner = readFileSync(join(recipe, 'tests/run-reference.sh'), 'utf8')
  const exported = runner.indexOf('dev export-preview "$preview" --output "$REGISTRY_FUNCTIONS_BUNDLE"')
  const inputs = runner.indexOf('node "$fixture" "$profile" "$REFERENCE_CONFIG" "$yaml" "$preview/project" ' +
    '"$REGISTRY_FUNCTIONS_BUNDLE"')
  const render = runner.indexOf('render-connections.py" --manifest "$REGISTRY_FUNCTIONS_BUNDLE/manifest.json"')
  assert.ok(exported >= 0 && exported < inputs && inputs < render)
})

test('the manual setup passes the exported bundle to the input generator', () => {
  const readme = readFileSync(join(recipe, 'README.md'), 'utf8')
  const setup = readme.slice(readme.indexOf('## Prepare the BReg deployment inputs manually'))
  const exported = setup.indexOf('dev export-preview "$PREVIEW" --output "$REGISTRY_FUNCTIONS_BUNDLE"')
  const inputs = setup.indexOf('node "$RECIPE/tests/prepare-inputs.mjs" breg "$REFERENCE_CONFIG" "$YAML_MODULE" ' +
    '"$PREVIEW/project" "$REGISTRY_FUNCTIONS_BUNDLE"\n')
  assert.ok(exported >= 0 && exported < inputs, 'The generator reads the store declaration from the exported bundle.')
})

test('a bundle without a store or provided connection needs no administrator input', {
  skip: !yamlModule,
}, async t => {
  const root = inputRoot(t, 'breg')
  const project = await stagePreview(root, {})
  writeFileSync(join(root, 'connections.yaml'), readFileSync(join(recipe, 'connections.yaml')))
  const staged = prepareInputs('breg', root, project, false, exportedBundle(root, {}))
  assert.equal(staged.status, 0, staged.stderr)
  assert.equal(existsSync(join(root, 'connections-admin')), false)
})

test('a ledger mapping alone leaves the plain BReg routes unchanged', { skip: !yamlModule }, async t => {
  const { parse, stringify } = await import(pathToFileURL(yamlModule))
  const root = inputRoot(t, 'breg')
  const mapping = parse(readFileSync(join(recipe, 'connections.yaml'), 'utf8'))
  mapping.connections.ledger = mappedLedger
  writeFileSync(join(root, 'connections.yaml'), stringify(mapping))
  const read = await stage(t, 'breg', { root })
  assert.deepEqual(Object.keys(read('session.yaml').functions.entries), ['register-business'])
})

test('the BReg proof checks Session against the declaration used for export and identity', { skip: !yamlModule }, async t => {
  const read = await stage(t, 'breg', { ledger: { provided: true } })
  assert.ok(read('service.yaml', text => text) === read('preview/service.yaml', text => text))
  // Both the candidate and ordinary paths pin their client archive before staging.
  const runner = readFileSync(join(recipe, 'tests/run-reference.sh'), 'utf8')
  const pin = runner.indexOf('await stagePreviewClient(preview, client, { pin: true })')
  const stageProof = runner.indexOf('node "$recipe/tests/stage-breg-preview.mjs" "$yaml" "$preview" "$REFERENCE_CONFIG"')
  const installPreview = runner.indexOf('npm ci --prefix "$preview"')
  const firstExport = runner.indexOf('dev export-preview')
  const rollout = runner.indexOf('dev export-preview', firstExport + 1)
  assert.ok(pin >= 0 && pin < stageProof && stageProof < installPreview && installPreview < firstExport)
  assert.ok(rollout > firstExport && rollout < runner.indexOf('node "$fixture" "$profile"'))
  // The runner regenerates the functions block after identity generation.
  const command = 'service session-functions --service "$preview/service.yaml" --session "$session_file"'
  const generate = runner.indexOf('session_file="$REFERENCE_CONFIG/session.yaml"\n  "$rstack" ' + command)
  const install = runner.indexOf("runtime.functions = parse(readFileSync(functions, 'utf8')).functions", generate)
  const check = runner.indexOf(command, install)
  assert.ok(generate >= 0 && install > generate && check > install)
  assert.ok(runner.slice(check, runner.indexOf('\nfi', check)).includes('--check'))
})

test('the chart checks the enriched declaration before rendering the Session gateway', {
  skip: !yamlModule,
}, async t => {
  const { parse } = await import(pathToFileURL(yamlModule))
  const root = inputRoot(t, 'casework')
  const read = await stage(t, 'casework', { chartReview: true, root })
  const serviceFile = 'chart-preview/service.yaml'
  const service = read(serviceFile)
  const digest = createHash('sha256').update(read(serviceFile, text => text)).digest('hex')
  assert.deepEqual(Object.keys(service.functions), ['register-business'])
  assert.doesNotMatch(read('chart-preview/web/src/page.ts', text => text), /claim-business/u)
  assert.doesNotMatch(read('chart-preview/web/public/index.html', text => text), /claimant-view/u)
  assert.throws(() => read('chart-preview/functions/claim-business/index.ts', text => text), { code: 'ENOENT' })
  assert.ok(service.roles.operator && service.roles['casework-staff'])
  assert.equal(read('session.yaml').functions.declarationDigest, 'sha256:' + digest)
  const registry = read('chart-preview/project/registry.yaml')
  assert.deepEqual(Object.keys(registry.actions).sort(), ['correct-status', 'register-business'])
  assert.deepEqual(Object.keys(registry.accessProfiles).sort(),
    ['business-registrar', 'operator', 'review-status', 'reviewer'])
  assert.equal(registry.recordTypes['business-claim-membership'], undefined)
  assert.equal(registry.recordTypes.business.mutationMode, 'create-only')
  assert.deepEqual(registry.recordTypes.business.fields.map(field => field.id),
    ['legal-name', 'registration-number', 'registering-office', 'status'])
  const dev = read('chart-preview/dev.yaml')
  assert.deepEqual(dev.people.operator.roles, ['operator'])
  assert.equal(dev.preview.actors['business-claimant'], undefined)
  assert.deepEqual(dev.preview.actors.operator.breg.post, ['/v1/actions/correct-status/proposals'])
  assert.deepEqual(dev.preview.actors.registrar.breg, (() => {
    const { preview: dev } = parse(readFileSync(join(preview, 'dev.yaml'), 'utf8'))
    return dev.actors?.registrar?.breg ?? dev.breg
  })())

  const ca = join(root, 'ca.pem')
  writeFileSync(ca, '-----BEGIN CERTIFICATE-----\nsynthetic\n-----END CERTIFICATE-----\n')
  const session = join(root, 'session.yaml')
  const before = read('session.yaml').functions.entries
  const prepared = spawnSync(process.execPath, [join(cluster, 'prepare-connections.mjs'), yamlModule,
    join(root, 'chart-preview'), session, ca], { encoding: 'utf8' })
  assert.equal(prepared.status, 0, prepared.stderr)
  const staged = read(serviceFile, text => text)
  const { functions } = parse(staged)
  assert.deepEqual(Object.keys(functions), ['register-business', ...businessStreamNames])
  assert.deepEqual(functions['register-business'].connections, ['ledger', 'issuer', 'journal'])
  const runtime = read('session.yaml')
  assert.equal(runtime.functions.declarationDigest, 'sha256:' + createHash('sha256').update(staged).digest('hex'))
  assert.deepEqual(runtime.functions.entries, before)

  const runner = readFileSync(join(cluster, 'run-one-host.sh'), 'utf8')
  const projection = runner.indexOf('node "$recipe/tests/claim-config.mjs" "$yaml" "$preview"')
  const inputs = runner.indexOf('node "$recipe/tests/prepare-inputs.mjs" casework')
  const review = runner.indexOf('node "$here/prepare-review.mjs"')
  const connections = runner.indexOf('node "$here/prepare-connections.mjs"')
  const identity = runner.indexOf('identity generate thunderid --deployment "$preview/identity-deployment.yaml"')
  const command = '"$artifacts/rstack" service session-functions --service "$preview/service.yaml" ' +
    '--session "$REFERENCE_CONFIG/session.yaml"'
  const generate = runner.indexOf(command)
  const install = runner.indexOf('node --input-type=module -e', generate)
  const check = runner.indexOf(command, install)
  const render = runner.indexOf('python3 -I "$repo/deploy/one_host_config.py"')
  assert.ok(projection >= 0 && inputs > projection && review > inputs && connections > review && identity > connections)
  assert.ok(generate > identity && install > generate && check > install && render > check)
  assert.ok(runner.slice(generate, install).includes('--identity "$generated/identity-receipt.json" |'))
  assert.ok(runner.slice(check, render).includes('--identity "$generated/identity-receipt.json" --check'))

  // Feed the runner's merge a generated block that disagrees with the original entry.
  // The subsequent rstack check must still see that difference.
  const entries = Object.fromEntries(businessStreamNames.map(name => [name, {
    prefix: '/api/functions/' + name, callers: { page: { signIns: ['registrar'] } },
  }]))
  entries['sse-answer'].stream = { idleSeconds: 30, maximumSeconds: 60, productCalls: false }
  const merged = spawnSync('bash', ['-euo', 'pipefail', '-c', runner.slice(install, check)], {
    env: { ...process.env, yaml: yamlModule, recipe, REFERENCE_CONFIG: root },
    input: JSON.stringify({ functions: { entries: { ...entries, 'register-business': {}, extra: {} } } }),
    encoding: 'utf8',
  })
  assert.equal(merged.status, 0, merged.stderr)
  assert.deepEqual(read('session.yaml').functions, { ...runtime.functions, entries: { ...before, ...entries } })
})

test('the Casework profile relays pages through the function host and seeding apart from it', {
  skip: !yamlModule,
}, async t => {
  const read = await stage(t, 'casework')
  const names = file => read(file).static_resources.listeners.map(item => item.name).sort()
  assert.deepEqual(names('casework/function-relay.yaml'),
    ['admin-pages', 'from_pages', 'to_functions_door'])
  // Casework adds no route out of the function host.
  assert.deepEqual(functionHostRoutes(read('casework/function-relay.yaml').static_resources),
    allowedFunctionHostRoutes)
  assert.deepEqual(names('casework/upstreams.yaml'), ['from_backend_casework',
    'from_registry', 'reviewer-tasks'])
  // The seeding client's relay listens only on its own loopback and reaches
  // Casework through its own owner-only socket, never the function host's.
  const backend = read('casework/backend-relay.yaml').static_resources
  assert.deepEqual(backend.listeners.map(item => [item.name, item.address]),
    [['to_casework', { socket_address: { address: '127.0.0.1', port_value: 8500 } }]])
  assert.deepEqual(relayRoutes(backend),
    [['to_casework', '127.0.0.1:8500', 'pipe:/run/products-relay/backend-casework.sock']])
  const upstreams = read('casework/upstreams.yaml').static_resources
  const from = upstreams.listeners.find(item => item.name === 'from_backend_casework')
  assert.deepEqual(from.address, { pipe: { path: '/run/products-relay/backend-casework.sock', mode: 0o600 } })
  // On the products' side, the seeding client's socket reaches only Casework
  // and the function host's reaches only BReg.
  assert.deepEqual(socketRoutes(upstreams, '/run/products-relay/backend-casework.sock'),
    [['pipe:/run/products-relay/backend-casework.sock', '127.0.0.1:8500']])
  assert.deepEqual(socketRoutes(upstreams, gatewayRegistrySocket), allowedGatewayRegistryRoutes)
})

// The security condition for function code that holds the caller's token: no profile this
// recipe ships sends the function host a product token under a sign-in that reaches staff work.
test('no profile sends the function host a staff or reviewer product token', { skip: !yamlModule }, async t => {
  const { parse } = await import(pathToFileURL(yamlModule))
  const shipped = path => parse(readFileSync(join(recipe, path), 'utf8'))
  const profiles = {
    breg: (await stage(t, 'breg'))('session.yaml'),
    casework: (await stage(t, 'casework'))('session.yaml'),
    coordinator: (await stage(t, 'coordinator'))('session.yaml'),
    chart: (await stage(t, 'casework', { chartReview: true }))('session.yaml'),
    'reviewed-notice': shipped('reviewed-notice/session.yaml'),
    'reviewed-source': shipped('reviewed-source/session.yaml'),
  }
  // BReg starts with the shipped file before regenerating its functions block.
  // Casework, Coordinator and the chart use staged files.
  assert.deepEqual(profiles.breg, shipped('session.yaml'))
  const runner = readFileSync(join(recipe, 'tests/run-reference.sh'), 'utf8')
  assert.ok(runner.includes([
    'session_file="$recipe/session.yaml"',
    'if [[ "$profile" == casework || "$profile" == coordinator ]]; then',
    '  session_file="$REFERENCE_CONFIG/session.yaml"',
    'fi',
  ].join('\n')))
  const chart = readFileSync(join(cluster, 'run-one-host.sh'), 'utf8')
  const chartStage = chart.indexOf('node "$recipe/tests/prepare-inputs.mjs" casework "$REFERENCE_CONFIG"')
  const chartReview = chart.indexOf('node "$here/prepare-review.mjs"')
  const chartSource = chart.indexOf('--source "$REFERENCE_CONFIG/session.yaml"')
  assert.ok(chartStage >= 0 && chartReview > chartStage && chartSource > chartReview)
  // Every profile's findings at once, so one failing profile hides no other.
  const findings = Object.entries(profiles).map(([profile, session]) => [profile, staffTokensToFunctionHost(session)])
  assert.deepEqual(Object.fromEntries(findings), Object.fromEntries(findings.map(([profile]) => [profile, []])))
})

test('the Coordinator proof uses the installed issuer resources', () => {
  const runner = readFileSync(join(recipe, 'tests/run-reference.sh'), 'utf8')
  const install = runner.indexOf('install -m 0600 "$generated/resources/resources.yaml"')
  const proof = runner.indexOf('node "$recipe/tests/stage-unlisted-coordinator.mjs"')
  const bootstrap = runner.indexOf('"${run[@]}" thunderid-setup\n')
  assert.ok(install >= 0 && proof > install && bootstrap > proof)
})

test('claim staging gives the comparison client only its own scoped Lookup', { skip: !yamlModule }, async t => {
  const read = await stage(t, 'breg', { claim: true })
  const { allowedClients, clientActorKinds, audience } = read('breg/identity-runtime.yaml').authentication.oidc.issuers.thunderid
  assert.deepEqual(allowedClients, [
    'business-registrar', 'business-claimant', 'register-business-functions-claim-service', 'business-claim-steward',
    'business-claim-proof-reader',
  ])
  assert.deepEqual(clientActorKinds, {
    'business-registrar': 'human',
    'business-claimant': 'human',
    'register-business-functions-claim-service': 'service',
    'business-claim-steward': 'human',
    'business-claim-proof-reader': 'service',
  })
  const service = read('service.yaml')
  assert.equal(service.connections, undefined)
  assert.equal(service.functions['register-business'].limits.timeoutSeconds, 22)
  assert.deepEqual(service.roles['claim-service'].accessProfiles, { breg: ['business-claim-service'] })
  assert.equal(service.roles.claimant, undefined)
  assert.deepEqual(service.roles['claim-proof-reader'], {
    actorKind: 'service', claims: ['registry_office'], accessProfiles: { breg: ['business-claim-proof-reader'] },
  })
  assert.deepEqual(read('identity-deployment.yaml').clients, [{
    id: 'business-claim-proof-reader', publicJwksFile: 'claim-authorization/proof-reader.jwks.json', roles: ['claim-proof-reader'],
    claims: { registry_office: 'central' },
  }])
  assert.deepEqual(read('identity-deployment.yaml').sessionExchangeClients, [{
    id: 'business-claimant',
    identityProvider: 'https://claimant.reference.test:9543',
    products: ['breg'],
    roles: [],
  }])
  const [publicKey] = read('claim-authorization/proof-reader.jwks.json', JSON.parse).keys
  assert.equal(publicKey.d, undefined)
  const { d, ...privateKeyPublicFields } = read('claim-authorization/proof-reader.jwk', JSON.parse)
  assert.ok(d)
  assert.deepEqual(privateKeyPublicFields, publicKey)
  const { parse } = await import(pathToFileURL(yamlModule))
  const registry = parse(readFileSync(join(preview, 'project/registry.yaml'), 'utf8'))
  const stagedRegistry = read('chart-preview/project/registry.yaml')
  const { 'business-claim-proof-reader': reader, ...originalProfiles } = stagedRegistry.accessProfiles
  assert.deepEqual(originalProfiles, registry.accessProfiles)
  assert.deepEqual(reader, {
    actorKind: 'service', requesterClients: ['business-claim-proof-reader'], principalClaim: 'sub',
    requiredScopes: ['registry:business:claim-proof-read'],
    permissions: { records: [{
      recordType: 'business', operations: ['lookup'],
      rowBoundaries: [{ field: 'registering-office', claim: 'registry_office', operator: 'equals' }],
      lookups: [{ selector: 'registration-number', valueOrigin: 'request' }],
    }] },
  })
  const claimProfile = registry.accessProfiles['business-claim-service']
  assert.deepEqual(claimProfile.requiredScopes, ['registry:business:claim'])
  assert.deepEqual(claimProfile.requesterClients, ['register-business-functions-claim-service'])
  assert.equal(claimProfile.actorKind, 'service')
  assert.deepEqual(Object.entries(stagedRegistry.accessProfiles)
    .filter(([, profile]) => Array.isArray(profile.requiredScopes) &&
      profile.requiredScopes.includes('registry:business:claim'))
    .map(([id]) => id), ['business-claim-service'])
  assert.deepEqual(Object.keys(claimProfile.permissions).sort(), ['actions', 'records'])
  assert.deepEqual(claimProfile.permissions.records.map(({ recordType, operations }) => [recordType, operations]),
    [['business', ['lookup']]])
  assert.deepEqual(claimProfile.permissions.actions.map(({ action, operations }) => [action, operations]),
    [['claim-business', ['invoke']]])
  const session = read('session.yaml')
  assert.equal(session.personAudience, audience)
  assert.deepEqual(Object.keys(session.functions.entries), ['register-business', 'claim-business'])
  assert.deepEqual(staffTokensToFunctionHost(session), [])
})

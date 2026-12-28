// The manual path and the runners share these operator steps, so the README's
// commands are the ones the automated proofs run. REFERENCE_YAML_MODULE names
// the yaml package entry point, as for the other recipe tests.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync,
  statSync, symlinkSync, writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const recipe = fileURLToPath(new URL('../', import.meta.url))
const yamlModule = process.env.REFERENCE_YAML_MODULE

function scratch(t) {
  const root = mkdtempSync(join(tmpdir(), 'reference-operator-steps-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return root
}

test('the ThunderID merge keeps the supplied blocks and adds the generated stores', { skip: !yamlModule }, async t => {
  const { parse, stringify } = await import(pathToFileURL(yamlModule))
  const root = scratch(t)
  writeFileSync(join(root, 'bootstrap.yaml'), stringify({
    server: { hostname: '0.0.0.0', port: 8090 }, jwt: { issuer: 'base' }, crypto: { keys: 'base' },
    database: { config: { host: 'postgres' } },
  }))
  writeFileSync(join(root, 'generated.yaml'), stringify({
    server: { public_url: 'https://identity.reference.test:9443' }, user: { store: 'generated' },
  }))
  const merged = spawnSync('node', [join(recipe, 'merge-thunderid-deployment.mjs'), yamlModule,
    join(root, 'bootstrap.yaml'), join(root, 'generated.yaml'), join(root, 'deployment.yaml')], { encoding: 'utf8' })
  assert.equal(merged.status, 0, merged.stderr)
  assert.equal(merged.stdout, '')
  assert.deepEqual(parse(readFileSync(join(root, 'deployment.yaml'), 'utf8')), {
    server: { hostname: '0.0.0.0', port: 8090, public_url: 'https://identity.reference.test:9443' },
    jwt: { issuer: 'base' }, crypto: { keys: 'base' }, database: { config: { host: 'postgres' } },
    user: { store: 'generated' },
  })
  assert.equal(statSync(join(root, 'deployment.yaml')).mode & 0o777, 0o600)
  const refused = spawnSync('node', [join(recipe, 'merge-thunderid-deployment.mjs'), yamlModule,
    join(root, 'bootstrap.yaml'), join(root, 'generated.yaml'), join(root, 'deployment.yaml')], { encoding: 'utf8' })
  assert.notEqual(refused.status, 0, 'The merge refuses to overwrite a deployment file.')
})

function namedConnections() {
  const readme = readFileSync(join(recipe, 'README.md'), 'utf8')
  return readme.slice(readme.indexOf('### Named connections'), readme.indexOf('#### Startup migrations'))
}

test('Named connections shows a provided database alongside external mappings', { skip: !yamlModule }, async () => {
  const { parse } = await import(pathToFileURL(yamlModule))
  const section = namedConnections()
  const example = /```yaml\n([\s\S]*?)\n```/u.exec(section)
  assert.ok(example, 'The guide gives a connections.yaml example.')
  const mapping = parse(example[1])
  const template = parse(readFileSync(join(recipe, 'connections.yaml'), 'utf8'))
  assert.deepEqual(mapping.connections.receipts, { provided: true })
  assert.equal(mapping.connections.ledger.credentialRef, 'secret:file/ledger-db')
  assert.equal(mapping.connections.mainframe.port, 3270)
  assert.deepEqual({ ...mapping, connections: {} }, template)
})

const ledgerDatabase = 'db_register_business_ledger_4f7fb122dfd15006'
const ledgerRole = 'rw_register_business_ledger_4f7fb122dfd15006'

test('Named connections explains the renderer warning even after the last provided mapping is gone', () => {
  const section = namedConnections()
  const warning = 'render-connections: warning: connection ledger is no longer provided. '
    + `Its database ${ledgerDatabase} and role ${ledgerRole} are kept in PostgreSQL. Nothing was dropped. `
    + 'Back up or drop the database yourself, then delete connection-ledger from the credential directory to stop this warning.'
  assert.ok(section.split('\n').includes(warning), 'Show the exact renderer warning.')
  const text = section.replaceAll(/\s+/gu, ' ')
  assert.match(text, /`register-business`.*previously.*`ledger: \{ provided: true \}`/u)
  assert.match(text, /`ledger`.*existing external database.*`receipts` is provided/u)
  assert.match(text, /every render.*last provided mapping.*no provisioner/u)
  assert.match(text, /back up the old database.*remove only the unused `connection-ledger`/iu)
  assert.match(text, /keep `ledger-db` and `connection-receipts`/iu)
})

test('Named connections explains the repeated provisioner warning and how to preserve the data', () => {
  const section = namedConnections()
  const warning = 'warning: connection ledger is no longer provided. '
    + `Its database "${ledgerDatabase}" and role "${ledgerRole}" are kept. Nothing was dropped. `
    + 'Back up or drop the database yourself when you no longer need it. (platform.provision.database-retained)'
  assert.ok(section.split('\n').includes(warning), 'Show the exact provisioner warning.')
  const text = section.replaceAll(/\s+/gu, ' ')
  assert.match(text, /remove its declaration.*function references.*mapping from `connections.yaml`/iu)
  assert.match(text, /renaming.*empty database.*does not move data/iu)
  assert.match(text, /every run.*marked database.*no longer provided/u)
  assert.match(text, /deleting the file does not stop this warning/iu)
  assert.match(text, /restore the original.*provided mapping/iu)
  assert.match(text, /verify the backup.*retire the old database/iu)
})

test('the guide stages the mapping before generating the private provisioner input', () => {
  const readme = readFileSync(join(recipe, 'README.md'), 'utf8')
  const setup = readme.slice(readme.indexOf('## Prepare the BReg deployment inputs manually'))
  const copy = setup.indexOf('cp "$RECIPE/connections.yaml" "$REFERENCE_CONFIG/connections.yaml"')
  const check = setup.indexOf('rstack service check-connections "$REFERENCE_CONFIG/connections.yaml"')
  const generate = setup.indexOf('node "$RECIPE/tests/prepare-inputs.mjs" breg "$REFERENCE_CONFIG"')
  const render = setup.indexOf('python3 "$RECIPE/render-connections.py"')
  assert.ok(copy >= 0 && copy < check && check < generate && generate < render,
    'prepare-inputs.mjs needs the checked mapping to stage the administrator file.')
  assert.ok(setup.includes('| `connections-admin/admin-database-url` |'))
})

test('the guide restores a missing provisioner input privately without rerunning setup', t => {
  const root = scratch(t)
  const readme = readFileSync(join(recipe, 'README.md'), 'utf8')
  const step = /```bash\n(install -d .*connections-admin"\ninstall -m [^\n]*admin-database-url")\n```/u.exec(readme)
  assert.ok(step, 'The guide stages a separate administrator file when the mapping was added late.')
  mkdirSync(join(root, 'breg/admin/secrets'), { recursive: true })
  writeFileSync(join(root, 'breg/admin/secrets/admin-database-url'), 'fixture')
  const staged = spawnSync('bash', ['-c', 'set -euo pipefail\n' + step[1]], {
    env: { ...process.env, REFERENCE_CONFIG: root }, encoding: 'utf8',
  })
  assert.equal(staged.status, 0, staged.stderr)
  assert.equal(staged.stdout, '')
  const dir = join(root, 'connections-admin')
  const file = join(dir, 'admin-database-url')
  assert.equal(lstatSync(dir).mode & 0o777, 0o700)
  assert.equal(lstatSync(file).mode & 0o777, 0o600)
  assert.equal(lstatSync(file).uid, process.getuid())
  assert.equal(readFileSync(file, 'utf8'), 'fixture')
})

test('the guide rotates only the provided receipts credential before recreating application', t => {
  const root = scratch(t)
  const readme = readFileSync(join(recipe, 'README.md'), 'utf8')
  const section = readme.slice(readme.indexOf('#### Rotate '), readme.indexOf('#### Connection relays and TLS'))
  const rotation = /```bash\n([\s\S]*?)\n```/u.exec(section)
  assert.ok(rotation, 'Named connections gives the commands to rotate a provided password.')
  const compose = /^compose=\(docker compose [^)]+\)$/mu.exec(readme)
  assert.ok(compose, 'Use the Compose array from manual setup.')

  // Only the stand-ins can run. Keep the argument trace separate from the rendered overlay.
  const mocks = `PATH=
exec 3>&1
record() { printf '%s\\n' "$@" >&3; [[ "$1" != "$fail" ]]; }
rm() { record rm "$@"; }
python3() { record python3 "$@" && printf 'overlay\\n'; }
docker() { record docker "$@"; }`
  const env = {
    REFERENCE_CONFIG: root, RECIPE: join(root, 'recipe'), REFERENCE_ENV: join(root, 'reference.env'),
    REGISTRY_FUNCTIONS_BUNDLE: join(root, 'export bundle'),
  }
  const directory = join(root, 'connection-credentials')
  const overlay = join(root, 'connections.compose.json')
  const up = ['docker', 'compose', '--project-name', 'business-reference', '--env-file', env.REFERENCE_ENV,
    '--file', join(env.RECIPE, 'compose.yaml'), '--file', overlay, 'up', '-d']
  const steps = [
    ['rm', '--', join(directory, 'connection-receipts')],
    ['python3', join(env.RECIPE, 'render-connections.py'), '--manifest', join(env.REGISTRY_FUNCTIONS_BUNDLE, 'manifest.json'),
      '--mapping', join(root, 'connections.yaml'), '--credential-directory', directory],
    up,
    [...up, '--force-recreate', 'application'],
  ]
  for (const [fail, count] of [['rm', 1], ['python3', 2], ['docker', 3], ['', 4]]) {
    const result = spawnSync('bash', ['-c', [mocks, compose[0], rotation[1]].join('\n')], {
      cwd: root, env: { ...env, fail }, encoding: 'utf8',
    })
    assert.equal(result.status, fail ? 1 : 0, result.stderr)
    assert.equal(result.stderr, '')
    assert.deepEqual(result.stdout.trimEnd().split('\n'), steps.slice(0, count).flat())
  }
  assert.equal(readFileSync(overlay, 'utf8'), 'overlay\n')
})

test('the guide lists provided database names offline without a credential directory', t => {
  const root = scratch(t)
  const readme = readFileSync(join(recipe, 'README.md'), 'utf8')
  const listing = /```bash\n(rstack service provision [\s\S]*?)\n```/u.exec(readme)
  assert.ok(listing, 'The guide gives the offline command for logical backups.')
  const result = spawnSync('bash', ['-c', 'PATH=\nrstack() { printf "%s\\n" "$@"; }\n' + listing[1]], {
    cwd: root, env: { REGISTRY_FUNCTIONS_BUNDLE: root }, encoding: 'utf8',
  })
  assert.equal(result.status, 0, result.stderr)
  assert.equal(result.stderr, '')
  assert.deepEqual(result.stdout.trimEnd().split('\n'), [
    'service', 'provision', '--manifest', join(root, 'manifest.json'), '--provided', 'receipts', '--print-sql', '--format', 'json',
  ])
})

test('staging a serving copy takes the runtime, the package and only the serving secrets', t => {
  const root = scratch(t)
  const admin = join(root, 'breg/admin')
  mkdirSync(join(admin, 'package'), { recursive: true })
  mkdirSync(join(admin, 'secrets'))
  writeFileSync(join(admin, 'runtime.yaml'), 'runtime\n')
  writeFileSync(join(admin, 'package/manifest.json'), '{}\n')
  for (const name of ['runtime-database-url', 'database-ca', 'audit-key', 'cursor-key', 'admin-database-url',
    'migration-database-url']) {
    writeFileSync(join(admin, 'secrets', name), name, { mode: 0o600 })
  }
  const staged = spawnSync('bash', [join(recipe, 'stage-runtime.sh'), root, 'breg', 'cursor-key'], { encoding: 'utf8' })
  assert.equal(staged.status, 0, staged.stderr)
  const runtime = join(root, 'breg/runtime')
  assert.equal(readFileSync(join(runtime, 'package/manifest.json'), 'utf8'), '{}\n')
  assert.equal(statSync(join(runtime, 'runtime.yaml')).mode & 0o777, 0o600)
  for (const dir of [runtime, join(runtime, 'secrets'), join(runtime, 'package')]) {
    assert.equal(statSync(dir).mode & 0o777, 0o700, dir)
  }
  for (const name of ['runtime-database-url', 'database-ca', 'audit-key', 'cursor-key']) {
    assert.equal(statSync(join(runtime, 'secrets', name)).mode & 0o777, 0o600, name)
  }
  for (const name of ['admin-database-url', 'migration-database-url']) {
    assert.equal(existsSync(join(runtime, 'secrets', name)), false, name)
  }
  const again = spawnSync('bash', [join(recipe, 'stage-runtime.sh'), root, 'breg'], { encoding: 'utf8' })
  assert.notEqual(again.status, 0, 'Staging refuses an existing serving copy.')
})

// The shared-process host checks each package against the project service.yaml
// names, so the workspace holds the copies that were packaged.
function stagedWorkspace(source, command) {
  const text = readFileSync(join(recipe, source), 'utf8').replaceAll('\\\n', '')
  const line = text.split('\n').find(item => item.trim().startsWith(command + ' --workspace '))
  assert.ok(line, source + ' stages the workspace.')
  const entries = line.slice(line.indexOf('--workspace ') + '--workspace '.length).trim().split(/\s+/u)
  return Object.fromEntries(entries.map(entry => entry.replaceAll('"', '').split('=')))
}

test('the runner and the guide stage the packaged projects beside the unchanged declaration', () => {
  const runner = stagedWorkspace('tests/run-reviewed-notice.sh', 'stage_runtime')
  assert.deepEqual(runner, {
    'reviewed-notice-service/service.yaml': '$service/service.yaml',
    'reviewed-notice-service/breg': '$service/breg',
    'reviewed-notice-service/casework': '$projects/casework',
    'reviewed-notice-service/messaging': '$service/messaging',
    'reviewed-notice': '$projects/reviewed-notice',
  })
  const guide = stagedWorkspace('reviewed-notice/README.md', 'bash "$RECIPE/stage-runtime.sh" "$REFERENCE_CONFIG"')
  const spelled = value => value.replace('$service', '$SERVICE').replace('$projects', '$WORK/projects')
  assert.deepEqual(guide, Object.fromEntries(Object.entries(runner).map(([to, from]) => [to, spelled(from)])))
})

test('staging a workspace copies each named source privately and refuses to escape or overwrite', t => {
  const root = scratch(t)
  const source = join(root, 'source')
  mkdirSync(join(source, 'casework/schemas'), { recursive: true })
  writeFileSync(join(source, 'service.yaml'), 'products: {}\n')
  writeFileSync(join(source, 'casework/schemas/a.json'), '{}\n')
  const stage = (config, ...entries) => {
    mkdirSync(join(root, config), { recursive: true })
    return spawnSync('bash', [join(recipe, 'stage-runtime.sh'), join(root, config), '--workspace', ...entries],
      { encoding: 'utf8' })
  }
  const entries = [`service/service.yaml=${source}/service.yaml`, `service/casework=${source}/casework`]
  const staged = stage('config', ...entries)
  assert.equal(staged.status, 0, staged.stderr)
  const workspace = join(root, 'config/compact/workspace')
  assert.equal(readFileSync(join(workspace, 'service/service.yaml'), 'utf8'), 'products: {}\n')
  assert.equal(readFileSync(join(workspace, 'service/casework/schemas/a.json'), 'utf8'), '{}\n')
  assert.equal(statSync(workspace).mode & 0o777, 0o700)
  assert.notEqual(stage('config', ...entries).status, 0, 'Staging refuses an existing workspace.')
  for (const [index, bad] of ['../out', '/out', 'a/../../out', ''].entries()) {
    const config = 'refused-' + index
    assert.notEqual(stage(config, `${bad}=${source}/service.yaml`).status, 0, bad)
    assert.equal(existsSync(join(root, config, 'compact')), false, bad)
  }
  assert.notEqual(stage('missing', 'service=' + join(root, 'absent')).status, 0)
  assert.notEqual(stage('none').status, 0, 'Staging needs at least one entry.')
})

const socketDirs = ['relay', 'products-relay', 'functions', 'doors/functions']
const configBackup = 'tar -C "$REFERENCE_CONFIG" --exclude "./relay/*" --exclude "./products-relay/*" --exclude "./functions/*" --exclude "./doors/*/*" --dereference --numeric-owner -cpzf "$backup/reference-config.tgz" .'
const configRestore = 'tar -C "$REFERENCE_CONFIG" --numeric-owner -xpzf "$backup/reference-config.tgz"'

function assertPrivateDirectories(root, paths) {
  assert.deepEqual(paths.filter(path => !existsSync(join(root, path))), [], 'Missing private directories')
  for (const path of paths) {
    const dir = join(root, path)
    const info = lstatSync(dir)
    assert.equal(info.uid, process.getuid(), path)
    assert.equal(info.gid, process.getgid(), path)
    assert.equal(info.mode & 0o777, 0o700, path)
    assert.deepEqual(readdirSync(dir), [], path)
  }
}

for (const [source, paths] of [
  ['README.md', socketDirs],
  ['reviewed-notice/README.md', socketDirs],
  ['tests/run-reference.sh', socketDirs],
  ['tests/run-reviewed-notice.sh', socketDirs],
  ['tests/run-reviewed-source.sh', [...socketDirs, 'doors/review']],
]) {
  test(source + ' creates the private socket directories before first start', t => {
    const root = scratch(t)
    const commands = readFileSync(join(recipe, source), 'utf8').replaceAll('\\\n', '')
    const step = /^(?:mkdir -p|install -d) "\$REFERENCE_CONFIG"\/\{.*products-relay.*$/mu.exec(commands)
    assert.ok(step && commands.slice(0, step.index).includes('\numask 077\n'))
    const made = spawnSync('bash', ['-c', 'set -euo pipefail\numask 077\n' + step[0]], {
      env: { ...process.env, REFERENCE_CONFIG: root }, encoding: 'utf8',
    })
    assert.equal(made.status, 0, made.stderr)
    assertPrivateDirectories(root, paths)
  })
}

test('the configuration archive restores private socket directories without runtime contents', t => {
  const root = scratch(t)
  const config = join(root, 'config')
  // The reviewed-source overlay also mounts a separate review door.
  const paths = [...socketDirs, 'doors/review']
  for (const path of paths) {
    mkdirSync(join(config, path), { recursive: true, mode: 0o700 })
    writeFileSync(join(config, path, 'runtime'), 'transient')
  }
  const readme = readFileSync(join(recipe, 'README.md'), 'utf8')
  const [backup, restore] = [...readme.matchAll(/^sudo (tar -C "\$REFERENCE_CONFIG" .*)$/gmu)].map(match => match[1])
  const run = command => {
    const result = spawnSync('bash', ['-c', 'set -euo pipefail\n' + command], {
      env: { ...process.env, REFERENCE_CONFIG: config, backup: root }, encoding: 'utf8',
    })
    assert.equal(result.status, 0, result.stderr)
  }
  run(backup)
  renameSync(config, join(root, 'old-config'))
  mkdirSync(config, { mode: 0o700 })
  run(restore)
  assertPrivateDirectories(config, paths)
})

test('the reviewed-notice runner proves backup and restore after the token check and before the receipt', () => {
  const runner = readFileSync(join(recipe, 'tests/run-reviewed-notice.sh'), 'utf8')
  const call = runner.indexOf('bash "$recipe/tests/backup-restore.sh" "$project" "$REFERENCE_CONFIG" "$scratch" ' +
    '"$REFERENCE_ISSUER_PORT" \\\n    "${compose[@]}" >"$scratch/backup-restore.log" 2>&1')
  assert.notEqual(call, -1, 'The runner calls backup-restore.sh with its project, inputs, scratch, issuer port and Compose.')
  assert.ok(runner.indexOf("phase 'check logs and audit files carry no token'") < call,
    'The token check reads the journey logs before the restore replaces the containers.')
  assert.ok(call < runner.indexOf('>"$proof" <<\'JS\''), 'A failed restore leaves no receipt.')
})

test('the restore check reads and writes the private inputs as root on Linux, as the README does', () => {
  const script = readFileSync(join(recipe, 'tests/backup-restore.sh'), 'utf8')
  assert.match(script, /if \[\[ "\$\(uname -s\)" == Linux \]\]; then sudo -n tar "\$@"; else tar "\$@"; fi/)
  const readme = readFileSync(join(recipe, 'README.md'), 'utf8')
  for (const command of [configBackup, configRestore]) {
    assert.ok(readme.includes('\nsudo ' + command + '\n'), 'The README runs ' + command)
    assert.ok(script.includes('\nas_root_' + command + '\n'), 'The restore check runs ' + command)
  }
  assert.doesNotMatch(script, /\ntar -C "\$REFERENCE_CONFIG"/)
})

// The archives hold every credential of the instance.
const archivesPrivate =
  'chmod 0600 "$backup"/{postgres-data,issuer-certs,issuer-secrets,reference-config,outside-inputs}.tgz'

// A new host can give a system user's name another ID, so every host archive
// keeps and restores numeric owners, and the archives are owner-only.
for (const readmePath of ['README.md', 'reviewed-notice/README.md']) {
  test(readmePath + ' keeps numeric owners in its host archives and makes them owner-only', () => {
    const readme = readFileSync(join(recipe, readmePath), 'utf8')
    const section = readme.slice(readme.indexOf('ack up and restore the instance\n'))
    const tars = [...section.matchAll(/\nsudo tar -C [^\n]*/g)].map(match => match[0].slice(1))
    assert.equal(tars.length, 4, 'The section archives and restores REFERENCE_CONFIG and the outside inputs.')
    for (const command of tars) assert.match(command, / --numeric-owner -[cx]pzf /, command)
    const backup = section.slice(0, section.indexOf('To restore'))
    const made = backup.indexOf('\nsudo ' + archivesPrivate + '\n')
    assert.ok(made > backup.indexOf('outside-inputs.tgz'), 'The backup makes every archive owner-only once written.')
  })
}

// The README's archive and restore commands for the inputs outside
// REFERENCE_CONFIG, without their `sudo`, so they run as this user in a scratch
// directory.
function outsideInputCommands(readme) {
  const command = direction => {
    const found = new RegExp('\\nsudo (tar -C / [^\\n]*-' + direction + 'pzf "\\$backup/outside-inputs\\.tgz"(?:[^\\n]*\\\\\\n)*[^\\n]*)\\n')
      .exec(readme)
    assert.ok(found, 'The README ' + (direction == 'c' ? 'archives' : 'restores') + ' the outside inputs.')
    return found[1]
  }
  return { backup: command('c'), restore: command('x') }
}

// Each recipe's outside inputs: the base recipe mounts a bundle; reviewed-notice
// has none.
const outsideInputs = {
  'README.md': ['REGISTRY_FUNCTIONS_BUNDLE', 'REFERENCE_ARTIFACTS', 'REFERENCE_ENV'],
  'reviewed-notice/README.md': ['REFERENCE_ARTIFACTS', 'REFERENCE_ENV'],
}

for (const [readmePath, names] of Object.entries(outsideInputs)) {
  test(readmePath + ' archives its outside inputs by contents, so the restore needs no link target', t => {
    const root = scratch(t)
    const { backup, restore } = outsideInputCommands(readFileSync(join(recipe, readmePath), 'utf8'))
    assert.deepEqual([...backup.matchAll(/"\$\{(\w+)#\/\}"/g)].map(match => match[1]), names,
      'The backup archives exactly the inputs this recipe has outside REFERENCE_CONFIG.')
    const live = join(root, 'live')
    const release = join(live, 'releases/v1')
    mkdirSync(release, { recursive: true })
    const bregctl = join(release, 'bregctl')
    writeFileSync(bregctl, 'bregctl executable\n')
    chmodSync(bregctl, 0o755)
    const inputs = Object.fromEntries(names.map(name => [name, join(live, name)]))
    for (const name of names) {
      if (name == 'REFERENCE_ARTIFACTS') {
        symlinkSync(release, inputs[name])
      } else if (name == 'REFERENCE_ENV') {
        writeFileSync(inputs[name], 'REFERENCE_UID=1000\n', { mode: 0o600 })
      } else {
        mkdirSync(inputs[name])
        writeFileSync(join(inputs[name], 'index.mjs'), name + '\n')
      }
    }
    const env = { ...process.env, ...inputs, backup: root }
    const archived = spawnSync('bash', ['-c', 'set -euo pipefail\n' + backup], { env, encoding: 'utf8' })
    assert.equal(archived.status, 0, archived.stderr)

    // A new host: neither the inputs nor the link's target exist.
    renameSync(live, join(root, 'old-host'))
    const restored = spawnSync('bash', ['-c', 'set -euo pipefail\n' + restore], { env, encoding: 'utf8' })
    assert.equal(restored.status, 0, restored.stderr)
    const artifacts = inputs.REFERENCE_ARTIFACTS
    assert.ok(lstatSync(artifacts).isDirectory(), 'The linked input comes back as a directory.')
    assert.equal(readFileSync(join(artifacts, 'bregctl'), 'utf8'), 'bregctl executable\n')
    assert.equal(statSync(join(artifacts, 'bregctl')).mode & 0o777, 0o755)
    assert.equal(readFileSync(inputs.REFERENCE_ENV, 'utf8'), 'REFERENCE_UID=1000\n')
    for (const name of names.filter(name => !['REFERENCE_ARTIFACTS', 'REFERENCE_ENV'].includes(name))) {
      assert.equal(readFileSync(join(inputs[name], 'index.mjs'), 'utf8'), name + '\n')
    }
  })
}

// The host serves every function from the checked bundle through the function's
// own defineFunction binding, so no guide, image or runner builds or passes a
// separate client for it.
test('no guide, image or runner builds or names a host client', () => {
  const files = [
    'README.md', 'reviewed-notice/README.md', 'reviewed-source/README.md', 'Dockerfile', 'compose.yaml',
    'casework/compose.yaml', 'coordinator/compose.yaml', 'tests/run-reference.sh', 'tests/run-reviewed-notice.sh',
    'tests/run-reviewed-source.sh', 'tests/backup-restore.sh', '../../README.md',
    '../../helm/registry-stack/tests/cluster/run-one-host.sh',
  ]
  for (const file of files) {
    assert.doesNotMatch(readFileSync(join(recipe, file), 'utf8'), /host[- ]client|REFERENCE_HOST_CLIENT/iu, file)
  }
})

// The restore's step that makes the missing parents of the outside inputs,
// owned by the operator, before root's tar would make them root-owned.
function parentsStep(text) {
  const found = /\n(for dir in [^\n]*; do\n  \[\[ -d "\$dir" \]\] \|\| sudo install -d -m 0700 -o "\$\{REFERENCE_UID:-1000\}" -g "\$\{REFERENCE_GID:-1000\}" "\$dir"\ndone)\n/
    .exec(text)
  assert.ok(found, 'The restore makes the missing parents of the outside inputs as the operator.')
  return found[1]
}

for (const [readmePath, names] of Object.entries(outsideInputs)) {
  test(readmePath + ' restores the outside inputs under parents the operator owns, and leaves existing ones', t => {
    const readme = readFileSync(join(recipe, readmePath), 'utf8')
    const restoreText = readme.slice(readme.indexOf('To restore, start from no instance'))
    const step = parentsStep(restoreText)
    assert.ok(restoreText.indexOf(step) < restoreText.indexOf(outsideInputCommands(readme).restore),
      'The parents exist before the outside inputs are restored.')
    assert.deepEqual([...step.split('\n')[0].matchAll(/"\$\{(\w+)%\/\*\}"/g)].map(match => match[1]), names)
    assert.match(restoreText, /the same `REFERENCE_UID` and `REFERENCE_GID`/)

    const root = scratch(t)
    const existing = join(root, 'existing')
    mkdirSync(existing)
    chmodSync(existing, 0o755)
    const inputs = Object.fromEntries(names.map((name, index) =>
      [name, join(index % 2 ? existing : join(root, 'new-' + index), name)]))
    const env = { ...process.env, ...inputs, REFERENCE_UID: String(process.getuid()), REFERENCE_GID: String(process.getgid()) }
    const made = spawnSync('bash', ['-c', 'set -euo pipefail\n' + step.replace(/sudo /g, '')], { env, encoding: 'utf8' })
    assert.equal(made.status, 0, made.stderr)
    for (const [index, name] of names.entries()) {
      const parent = statSync(join(inputs[name], '..'))
      assert.equal(parent.uid, process.getuid(), name)
      assert.equal(parent.mode & 0o777, index % 2 ? 0o755 : 0o700, name + ': an existing parent keeps its mode.')
    }
  })
}

test('the base restore makes the parents for owner 1000 when REFERENCE_UID and REFERENCE_GID are unset', t => {
  const root = scratch(t)
  const step = parentsStep(readFileSync(join(recipe, 'README.md'), 'utf8'))
  const calls = join(root, 'install-calls')
  const env = { ...process.env, CALLS: calls }
  delete env.REFERENCE_UID
  delete env.REFERENCE_GID
  for (const name of outsideInputs['README.md']) env[name] = join(root, 'new-' + name, name)
  // A stand-in install records what root would be asked to create.
  const stub = 'install() { printf "%s\\n" "$*" >>"$CALLS"; }\n'
  const made = spawnSync('bash', ['-c', 'set -euo pipefail\n' + stub + step.replace(/sudo /g, '')], { env, encoding: 'utf8' })
  assert.equal(made.status, 0, made.stderr)
  const lines = readFileSync(calls, 'utf8').trim().split('\n')
  assert.equal(lines.length, outsideInputs['README.md'].length)
  for (const line of lines) assert.match(line, /^-d -m 0700 -o 1000 -g 1000 \//)
})

test('reviewed-notice backs up and restores with its own commands, and the restore check runs them', () => {
  const readme = readFileSync(join(recipe, 'reviewed-notice/README.md'), 'utf8')
  const script = readFileSync(join(recipe, 'tests/backup-restore.sh'), 'utf8')
  assert.doesNotMatch(readme, /base recipe's\s+commands/i,
    "The base recipe's backup archives a bundle this overlay does not have.")
  const section = readme.slice(readme.indexOf('### Back up and restore the instance'), readme.indexOf('## What the runner sets'))
  assert.match(section, /\nbackup=\/srv\/backups\/\$PROJECT-/)
  assert.doesNotMatch(section, /^PROJECT=/mu, 'The project comes from REFERENCE_ENV.')
  assert.doesNotMatch(section, /REGISTRY_FUNCTIONS_BUNDLE|--build/,
    'The overlay has no bundle and no application image to build.')
  const { backup, restore } = outsideInputCommands(section)
  for (const command of [backup, restore, configBackup, configRestore]) {
    assert.ok(section.includes('\nsudo ' + command + '\n'), 'The section runs ' + command)
    assert.ok(script.includes('\nas_root_' + command + '\n'), 'The restore check runs ' + command)
  }
  assert.ok(script.includes('\nas_root ' + archivesPrivate + '\n'), 'The restore check makes the archives owner-only.')
  const parents = parentsStep(section).replace('sudo install', 'as_root install')
  const restoring = script.indexOf('\nas_root_' + restore + '\n')
  assert.ok(script.includes('\n' + parents + '\n') && script.indexOf(parents) < restoring,
    'The restore check makes the missing parents as the section does, before the restore.')
  const unprivileged = script.indexOf('[[ -O "$outside" && -r "$REFERENCE_ENV" && -x "$REFERENCE_ARTIFACTS/bregctl" ]]')
  assert.ok(unprivileged > restoring, 'The restore check reads the restored inputs as the operator, not as root.')
  assert.ok(script.indexOf('mv "$outside" "$scratch/replaced-outside"') < script.indexOf(parents),
    'The parents do not exist when the restore check makes them.')
  const create = /\n("\$\{compose\[@\]\}" create[^\n]*)\n/.exec(section.slice(section.indexOf('To restore')))
  assert.ok(create, 'The section restore creates the project.')
  assert.ok(script.includes('\n' + create[1] + '\n'), 'The restore check creates the project as the section does.')
  assert.doesNotMatch(script, /create --build/)
  // The outside inputs are gone, link target included, before the restore.
  const removed = script.indexOf('mv "$outside" "$scratch/replaced-outside"')
  assert.ok(removed != -1 && removed < script.indexOf('\nas_root_' + restore + '\n'),
    'The restore check removes the outside inputs before restoring them.')
  assert.match(script, /\nln -s releases\/current "\$outside\/artifacts"\n/,
    'The restore check keeps REFERENCE_ARTIFACTS as a link to a release directory.')
})

// On Linux the runner hands some inputs to a service's user with owner-only
// modes. From then on its own unprivileged shell cannot list or read them, so a
// host-side glob or read of those paths fails there while OrbStack, which
// ignores host ownership, passes.
function readsOfServiceOwnedPaths(script) {
  const lines = script.split('\n')
  const unquote = text => text.replace(/"/g, '')
  const braces = text => {
    const match = /^(.*?)\{([^{}]*)\}(.*)$/.exec(text)
    return match ? match[2].split(',').flatMap(part => braces(match[1] + part + match[3])) : [text]
  }
  const resolve = word => {
    const array = /^"\$\{(\w+)\[@\]\}"$/.exec(word)
    if (array) {
      const definition = lines.find(line => line.startsWith(array[1] + '=('))
      return definition.slice(array[1].length + 2, -1).split(/\s+/).flatMap(item => braces(unquote(item)))
    }
    const scalar = /^"\$(\w+)"$/.exec(word)
    if (scalar) {
      const definition = lines.find(line => line.startsWith(scalar[1] + '='))
      if (definition) return [unquote(definition.slice(scalar[1].length + 1))]
    }
    return [unquote(word)]
  }
  const owned = []
  const findings = new Set()
  lines.forEach((line, index) => {
    const words = line.trim().split(/\s+/)
    if (words[0] === 'own') {
      owned.push(...words.slice(2).flatMap(resolve))
      return
    }
    const named = line.split(/\s+/).flatMap(word => braces(unquote(word)))
    for (const path of owned) {
      for (const word of named) {
        if (!(word === path || word.startsWith(path + '/') || word.startsWith(path + ':'))) continue
        // A Compose or Docker mount names the path as SOURCE:TARGET; the daemon reads it.
        const mount = word.startsWith(path + ':')
        if (word.includes('*') || (!mount && !line.includes('sudo -n'))) findings.add(`${index + 1}: ${line.trim()}`)
      }
    }
  })
  return [...findings]
}

test('the service-owned check catches a host-side glob of an owned directory', () => {
  const script = [
    'paths=("$CONFIG/issuer/"{secrets,keys})',
    'own 10001:10001 "${paths[@]}"',
    'sudo -n cp "$CONFIG/issuer/"{keys/a,secrets/*} "$out/"',
    'cat "$CONFIG/issuer/keys/a"',
    'run --volume "$CONFIG/issuer/keys:/run/keys:ro" issuer',
    'sudo -n sh -c \'cp "$1"/secrets/* "$2/"\' sh "$CONFIG/issuer" "$out"',
  ].join('\n')
  assert.deepEqual(readsOfServiceOwnedPaths(script), [
    '3: sudo -n cp "$CONFIG/issuer/"{keys/a,secrets/*} "$out/"',
    '4: cat "$CONFIG/issuer/keys/a"',
  ])
})

test('the reviewed-notice runner never globs or reads a directory it handed to a service user', () => {
  const runner = readFileSync(join(recipe, 'tests/run-reviewed-notice.sh'), 'utf8')
  assert.deepEqual(readsOfServiceOwnedPaths(runner), [])
})

test('the restore check tears down the instance with the README command', () => {
  const readme = readFileSync(join(recipe, 'README.md'), 'utf8')
  const script = readFileSync(join(recipe, 'tests/backup-restore.sh'), 'utf8')
  const teardown = '"${compose[@]}" --profile setup down --volumes --remove-orphans --rmi local'
  assert.ok(readme.includes('\n' + teardown + '\n'), 'The README removes the instance with this command.')
  assert.ok(script.split('\n').some(line => line.trim() === teardown),
    'The restore check removes the locally built image as the README does, so a restore must rebuild it.')
  const create = /\n("\$\{compose\[@\]\}" create[^\n]*)\n/
  const restored = create.exec(readme.slice(readme.indexOf('To restore, start from no instance')))
  assert.ok(restored, 'The README restore creates the project.')
  assert.equal(restored[1], '"${compose[@]}" create --build',
    'A restore on a new host has no application image to reuse, so the base recipe builds it.')
})

test('each runner removes the copied issuer secrets once the agent bootstrap has read them', () => {
  for (const [name, directory] of [
    ['run-reviewed-notice.sh', '"$agent_secrets"'],
    ['run-reviewed-source.sh', '"$agent_secrets"'],
    ['run-reference.sh', '"$REFERENCE_CONFIG/thunderid/agent-secrets"'],
  ]) {
    const runner = readFileSync(join(recipe, 'tests', name), 'utf8')
    const bootstrap = runner.search(/:\/run\/identity-secrets:ro"[^\n]*\n?[^\n]*thunderid-setup setup/)
    assert.notEqual(bootstrap, -1, name + ' runs the agent bootstrap.')
    const removal = runner.indexOf('sudo -n rm -r -- ' + directory)
    assert.ok(removal > bootstrap, name + ' removes the copied issuer secrets after the agent bootstrap.')
    assert.doesNotMatch(runner.slice(runner.indexOf('\n', removal)), /agent[-_]secrets/, name + ' uses no copied issuer secret afterwards.')
  }
})

// The guide's count of relay sockets is the number the base recipe's relays use.
test('the guide counts the relay sockets the base recipe uses', () => {
  const sockets = new Set(['edge.yaml', 'function-relay.yaml', 'upstreams.yaml', 'session.yaml'].flatMap(file =>
    readFileSync(join(recipe, file), 'utf8').match(/\/run\/(?:relay|products-relay|registry\/(?:doors\/(?:functions|review)|functions))\/[a-z-]+\.sock/gu) ?? []))
  const words = ['zero', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight']
  const readme = readFileSync(join(recipe, 'README.md'), 'utf8').replaceAll(/\s+/gu, ' ')
  assert.match(readme, new RegExp(`over ${words[sockets.size]} private owner-only Unix sockets`, 'u'))
})

// The restore sets the same three outside inputs the backup archives, and no others.
test('the restore names the outside inputs the backup archives', () => {
  const readme = readFileSync(join(recipe, 'README.md'), 'utf8')
  const archived = /outside-inputs\.tgz" ([^\n]+)\n\s+([^\n]+)\n/u.exec(readme)
  assert.ok(archived, 'The backup archives the outside inputs.')
  const inputs = [...(archived[1] + archived[2]).matchAll(/\$\{([A-Z_]+)#\/\}/gu)].map(match => match[1])
  assert.deepEqual(inputs, ['REGISTRY_FUNCTIONS_BUNDLE', 'REFERENCE_ARTIFACTS', 'REFERENCE_ENV'])
  const restore = /Set `RECIPE`, `REFERENCE_CONFIG`([^.]*)as\s+before/u.exec(readme)
  assert.ok(restore, 'The restore says which paths to set.')
  assert.deepEqual([...restore[1].matchAll(/`([A-Z_]+)`/gu)].map(match => match[1]), inputs)
})

// The candidate runner requires the staged workflow check, so a missing yaml package fails the
// Coordinator suite instead of skipping that check.
test('the Coordinator suite fails without the yaml package when a run requires it', () => {
  const env = { ...process.env, REFERENCE_YAML_REQUIRED: '1' }
  delete env.REFERENCE_YAML_MODULE
  delete env.NODE_TEST_CONTEXT
  const run = spawnSync(process.execPath, ['--test', join(recipe, 'tests/coordinator.test.mjs')], { env, encoding: 'utf8' })
  assert.notEqual(run.status, 0, run.stdout)
  assert.match(run.stdout, /Set REFERENCE_YAML_MODULE to the staged yaml package/u)
})

// Function code runs in the host's process and can log its own objects with a caller field, so
// a failed Coordinator proof prints only the validated outcome fields of each line.
test('a failed Coordinator proof prints only the validated outcome fields', () => {
  const runner = readFileSync(join(recipe, 'tests/run-reference.sh'), 'utf8')
  const program = /^\s*coordinator_outcome_fields='([^']+)'$/mu.exec(runner)?.[1]
  assert.ok(program, 'The runner names the outcome projection.')
  const logged = [
    { function: 'coordinator-check', caller: 'coordinator', status: 400, input: 'synthetic value' },
    { function: 'Bearer synthetic', caller: 'coordinator', status: '401 synthetic' },
    { function: null, caller: 'coordinator', status: 404 },
    // A well-formed name the bundle does not serve, which function code could log.
    { function: 'synthetic-value', caller: 'coordinator', status: 200 },
  ]
  const run = spawnSync('jq', ['-c', program], { input: JSON.stringify(logged), encoding: 'utf8' })
  assert.equal(run.status, 0, run.stderr)
  assert.deepEqual(JSON.parse(run.stdout), [
    { function: 'coordinator-check', caller: 'coordinator', status: 400 },
    { function: null, caller: 'coordinator', status: null },
    { function: null, caller: 'coordinator', status: 404 },
    { function: null, caller: 'coordinator', status: 200 },
  ])
  assert.match(runner, /printf 'Coordinator calls the reference host logged: %s\\n' "\$\(coordinator_outcomes\)" >&2/u)
  assert.doesNotMatch(runner, /"\$\(coordinator_calls\)" >&2/u)
})

test('the runner checks machine-door refusals before the proof and requires one host call', () => {
  const runner = readFileSync(join(recipe, 'tests/run-reference.sh'), 'utf8')
  const serving = runner.indexOf('\nwait_for_serving || refuse ')
  const ready = runner.indexOf('"${run[@]}" --no-deps machine-door-proof')
  const proof = runner.indexOf(' coordinator-proof ')
  assert.ok(serving !== -1 && serving < ready && ready < proof, 'The runner checks the door between serving and the proof.')
  const program = /^\s*coordinator_calls \| jq -e '([^']+)'/mu.exec(runner)?.[1]
  assert.ok(program, 'The runner requires exact host outcomes.')
  const receipt = { function: 'coordinator-check', caller: 'coordinator', status: 200 }
  const accepts = calls => spawnSync('jq', ['-e', program], { input: JSON.stringify(calls), encoding: 'utf8' }).status === 0
  assert.ok(accepts([receipt]))
  for (const calls of [
    [], [receipt, receipt], [{ ...receipt, status: 403 }], [{ ...receipt, caller: 'machine' }],
    [{ ...receipt, function: 'register-business' }], [{ ...receipt, input: 'synthetic' }],
  ]) {
    assert.ok(!accepts(calls), JSON.stringify(calls))
  }
  const readme = readFileSync(join(recipe, 'README.md'), 'utf8')
  assert.match(readme, /runs `machine-door-proof`[\s\S]*?then runs `coordinator-proof`/u)
})

test('the Coordinator proof runs once the reference host serves', () => {
  const runner = readFileSync(join(recipe, 'tests/run-reference.sh'), 'utf8')
  const serving = runner.indexOf('\nwait_for_serving || refuse ')
  const proof = runner.indexOf(' coordinator-proof ')
  assert.notEqual(serving, -1, 'The runner waits for the host to serve.')
  assert.notEqual(proof, -1, 'The runner runs the Coordinator proof.')
  assert.ok(serving < proof, 'The proof calls the host only after its listeners answer.')
})

test('the BReg runner mounts a bounded journal and runs the live host-failure proof', () => {
  const runner = readFileSync(join(recipe, 'tests/run-reference.sh'), 'utf8')
  assert.match(runner, /journal_size=512k/u)
  assert.doesNotMatch(runner, /if "\$claim"; then journal_size=/u)
  assert.match(runner, /mount -t tmpfs .*size=\$journal_size/u)
  assert.match(runner, /umount "\$REFERENCE_CONFIG\/session\/audit"/u)
  const proof = readFileSync(join(recipe, 'tests/door-proof.mjs'), 'utf8')
  assert.match(proof, /await proveHostFailure\(/u)
  assert.match(proof, /await proveJournalRecovery\(/u)
})

// The commands of the reviewed-notice upgrade by the marker before each block,
// in the order of the page. tests/rehearse-upgrade.sh runs the same blocks.
function upgradeBlocks() {
  const readme = readFileSync(join(recipe, 'reviewed-notice/README.md'), 'utf8')
  const section = readme.slice(readme.indexOf('\n### Upgrade\n'), readme.indexOf('\n### Go back after a failed upgrade\n'))
  return new Map([...section.matchAll(/^ *<!-- (?:upgrade|online-backup): (\S+) -->\n *```bash\n([\s\S]*?)\n *```$/gmu)]
    .map(match => [match[1], match[2]]))
}

test('the reviewed-notice upgrade gives BReg a package beside the active one', () => {
  const runtime = readFileSync(join(recipe, 'reviewed-notice/breg-runtime.yaml'), 'utf8')
  const active = /^ {2}root: (\/run\/breg\/\S+)$/mu.exec(runtime)?.[1]
  assert.ok(active, 'The runtime file names the active package.')
  const blocks = upgradeBlocks()
  for (const [name, command] of [['plan', 'plan'], ['apply', 'apply'], ['apply-as-a-person', 'apply']]) {
    const call = new RegExp('breg-admin ' + command + ' [\\s\\S]*?--package (\\S+)', 'u').exec(blocks.get(name) ?? '')
    assert.ok(call, 'The page has a block that runs breg-admin ' + command + '.')
    // With the new package in the place of the active one, bregctl answers apply.package.active-mismatch.
    assert.notEqual(call[1], active)
    assert.equal(call[1], '/run/breg/successor')
  }
  assert.match(blocks.get('packages'), /breg\/admin\/successor"/u)
  assert.doesNotMatch(blocks.get('packages'), /breg\/admin\/package/u)
  const names = [...blocks.keys()]
  assert.ok(names.indexOf('apply') < names.indexOf('activate'), 'The folders change after the activation.')
})

test('the reviewed-notice upgrade changes the BReg runtime file only after the stop', () => {
  const blocks = upgradeBlocks()
  // The running release refuses the new member, so until the stop the new bregctl reads a copy.
  for (const name of ['breg-check', 'roles']) {
    assert.match(blocks.get(name), /--volume "\$NEW_WORK\/breg-runtime\.yaml:\/run\/breg\/runtime\.yaml:ro"/u, name)
  }
  const changes = [...blocks].filter(([, block]) => /state-tls-termination\.mjs" "\$YAML_MODULE" \\\n *"\$REFERENCE_CONFIG\/breg\/admin\/runtime\.yaml" "\$REFERENCE_CONFIG\/breg\/admin\/runtime\.yaml"/u.test(block))
  assert.deepEqual(changes.map(([name]) => name), ['packages'])
})

test('the reviewed-notice upgrade asks the new Coordinator before anything stops', () => {
  const names = [...upgradeBlocks().keys()]
  assert.deepEqual(names, ['env-lines', 'open-cases', 'schema-test', 'build', 'coordinator-check', 'retain-check', 'retain', 'breg-check', 'roles', 'stop', 'dump', 'switch', 'packages',
    'plan', 'apply', 'apply-as-a-person', 'activate', 'stage', 'serve'])
  const blocks = upgradeBlocks()
  assert.match(blocks.get('coordinator-check'), /\$NEW_ARTIFACTS\/coordinatorctl:[\s\S]* plan$/u)
  const readme = readFileSync(join(recipe, 'reviewed-notice/README.md'), 'utf8')
  assert.ok(readme.indexOf('`Another version created this namespace`') < readme.indexOf('<!-- upgrade: stop -->'),
    'The page explains the refusal before the stop.')
})

test('the reviewed-notice upgrade builds without a change to the running instance', () => {
  const blocks = upgradeBlocks()
  for (const name of ['build', 'coordinator-check', 'breg-check', 'roles']) {
    assert.doesNotMatch(blocks.get(name), /(?:--output|>|cp -R [^\n]*) *"\$REFERENCE_CONFIG/u, name)
    assert.doesNotMatch(blocks.get(name), /\b(?:mv|rm|sed -i)\b/u, name)
  }
})

test('the reviewed-notice upgrade applies the BReg package without a person only when bregctl allows it', () => {
  const blocks = upgradeBlocks()
  // One command for each line of a block, with its continuation lines.
  const commands = name => blocks.get(name).replace(/\\\n\s*/gu, '').split('\n').map(line => line.trim())
  const bregApply = name => commands(name).filter(line => line.includes(' breg-admin apply '))
  const [unattended, person] = [bregApply('apply'), bregApply('apply-as-a-person')]
  assert.equal(unattended.length, 1)
  assert.equal(commands('apply').at(-1), unattended[0], 'BReg comes last, so its refusal stops no other product.')
  assert.match(unattended[0], / --unattended /u)
  assert.match(unattended[0], / --expected-digest "\$BREG_PACKAGE_DIGEST" --operator-reference "\$\{OPERATOR_REFERENCE:\?/u)
  // The person applies the same package under the same reference. Only the question is gone.
  assert.deepEqual(person, [unattended[0].replace(' --unattended', '')])
  // The other products have no such answer and keep their own command.
  const others = commands('apply').filter(line => / (?:casework|messaging|coordinator)-admin /u.test(line))
  assert.equal(others.length, 3)
  assert.ok(others.every(line => !/unattended|operator-reference/u.test(line)))
  // Only a missing role needs the administrator.
  for (const name of ['breg-check', 'plan', 'apply', 'apply-as-a-person']) assert.doesNotMatch(blocks.get(name), /admin-(?:url|database)/u, name)
  assert.match(blocks.get('roles'), /--admin-url-file/u)
})

test('the reviewed-notice upgrade explains each answer of bregctl before the command that follows it', () => {
  const upgrade = noticeSection('Upgrade', 'Go back after a failed upgrade').replace(/\s+/gu, ' ')
  const inOrder = texts => {
    const places = texts.map(text => upgrade.indexOf(text))
    texts.forEach((text, index) => assert.ok(places[index] >= 0, 'The page says: ' + text))
    assert.deepEqual(places, places.toSorted((one, other) => one - other), texts[0])
  }
  inOrder(['<!-- upgrade: breg-check -->', 'Look for `applies unattended` in the answer', '**`yes`:**', '**`no`:**', '`needs a person because`',
    '`breg.unattended.trial-not-finished` is no reason to decide', '`breg.unattended.open-hook-answers-refused`', '`apply.database.prerequisite-missing`', 'Only for a missing role',
    '<!-- upgrade: roles -->', '<!-- upgrade: stop -->', 'Run the block of step 2 that asks BReg once more', 'Now make a backup'])
  // The files change in step 4, so after it the old release must not start again.
  inOrder(['<!-- upgrade: stop -->', 'Start the old release again', '<!-- upgrade: switch -->', '<!-- upgrade: plan -->', 'Do not start the old release now', '<!-- upgrade: apply -->'])
  inOrder(['<!-- upgrade: apply -->', '`Activated the package over its predecessor`', '`this package does not apply unattended, and nothing was changed`',
    '`No activation was started`', 'after a person has read the reasons and accepted them', '<!-- upgrade: apply-as-a-person -->', '<!-- upgrade: activate -->'])
  // The words of the page are the words of bregctl.
  const bregctl = readFileSync(join(recipe, '../../../crates/registry-bregctl/src/lib.rs'), 'utf8')
  for (const words of ['"applies unattended"', '"needs a person because"', '"Activated the package over its predecessor."',
    '"this package does not apply unattended, and nothing was changed: {}"']) assert.ok(bregctl.includes(words), words)
})

// The section of the reviewed-notice page from one heading to the next one.
function noticeSection(heading, next) {
  const readme = readFileSync(join(recipe, 'reviewed-notice/README.md'), 'utf8')
  const [start, end] = [readme.indexOf('\n### ' + heading + '\n'), readme.indexOf('\n### ' + next + '\n')]
  assert.ok(start >= 0 && end > start, 'The page has the section ' + heading + '.')
  return readme.slice(start, end)
}

test('the reviewed-notice restore marks and settles the waiting notices before anything starts', () => {
  const drill = noticeSection('Restore drill', 'What the backup holds')
  const names = [...drill.matchAll(/^<!-- online-backup: (\S+) -->$/gmu)].map(match => match[1])
  assert.deepEqual(names, ['sink', 'check', 'put-back', 'adopt', 'sign-out', 'park-check', 'park', 'unknown',
    'settle-sent', 'settle-not-sent', 'start', 'open'])
  const block = name => drill.split('<!-- online-backup: ' + name + ' -->\n```bash\n')[1].split('\n```')[0]
  assert.match(block('park-check'), /park-restored [\s\S]*--accepted-before "\$\(date -u \+%Y-%m-%dT%H:%M:%SZ\)"$/u)
  assert.equal(block('park'), block('park-check') + ' --apply')
  assert.match(block('settle-sent'), / --outcome sent --apply "\$message"$/u)
  assert.match(block('settle-not-sent'), / --outcome not-sent --apply "\$message"$/u)
  assert.match(drill, /Nothing keeps back Coordinator and the hooks of BReg and Casework/u)
})

test('serving again after a lost server holds every send, also of Coordinator', () => {
  const again = noticeSection('Serve again after a lost server', 'What the backup holds').replace(/^ {3}/gmu, '')
  const names = [...again.matchAll(/^<!-- online-backup: (\S+) -->$/gmu)].map(match => match[1])
  assert.deepEqual(names, ['hold-all', 'hold-open', 'hold-messaging', 'queued', 'cancel', 'release', 'hold-ended'])
  const block = name => again.split('<!-- online-backup: ' + name + ' -->\n```bash\n')[1].split('\n```')[0]
  // The hold is in the environment file alone, so no shell and no script can lose it.
  const hold = name => /echo 'REFERENCE_RESTORE_HOLD=(\w+)'/u.exec(block(name))?.[1]
  assert.deepEqual(['hold-all', 'hold-messaging', 'release'].map(hold), ['all', 'messaging', undefined])
  assert.doesNotMatch(again, /export|compose\+=/u)
  for (const name of ['hold-all', 'hold-messaging']) assert.match(block(name), / --scale gateway=0$/mu)
  assert.match(block('hold-open'), / --no-deps gateway$/mu)
  assert.doesNotMatch(block('release'), /gateway/u)
  // People reach the server only after those whom the restore brought back are out again.
  const order = ['Close everything that leads people to this server', 'names `breg`,\n`casework`, `coordinator` and `messaging`',
    'take away again whom you\nremoved', '<!-- online-backup: hold-open -->', '<!-- online-backup: release -->', '<!-- online-backup: hold-ended -->', 'undo step 1']
    .map(text => again.indexOf(text))
  assert.ok(order[0] >= 0, 'The page closes the way to the server first.')
  assert.deepEqual(order, order.toSorted((one, other) => one - other))
  const drill = readFileSync(join(recipe, 'tests/online-backup-restore.sh'), 'utf8')
  // An operator needs days for these steps, so the later ones run in a new shell.
  const later = ['hold-messaging', 'release', 'hold-ended']
  assert.match(drill, /^new_shell renew-certificates\b/mu)
  for (const name of names) assert.match(drill, new RegExp(`^${later.includes(name) ? 'new_shell' : '(?:run|timed)_page'} ${name}\\b`, 'mu'))
})

test('going back after the new release was started marks the notices first', () => {
  const back = noticeSection('Go back after a failed upgrade', 'Return to separate containers').replace(/\s+/gu, ' ')
  assert.match(back, /Did you run step 8 of the upgrade\?\*\* If not, nothing left the server after the backup/u)
  assert.match(back, /If you did, notices may have left, also when the start failed/u)
  assert.match(back, /mark and settle the notices as in step 6 of the \[restore drill\]\(#restore-drill\) before anything starts/u)
  // The restore block of a stopped backup ends with a start of everything.
  assert.match(back, /If you ran step 8 of the upgrade, leave out the last line of that block/u)
  assert.match(back, /messagingctl:\/opt\/native\/messagingctl:ro/u)
  const stopped = readFileSync(join(recipe, 'reviewed-notice/README.md'), 'utf8')
    .split('<!-- upgrade: stopped-restore -->\n```bash\n')[1].split('\n```')[0]
  assert.match(stopped.split('\n').at(-1), /^"\$\{compose\[@\]\}" up /u)
  assert.match(upgradeBlocks().get('serve'), /^ *"\$\{compose\[@\]\}" up /mu)
  assert.match(noticeSection('Upgrade', 'Go back after a failed upgrade'), /\n8\. Start the instance:/u)
})

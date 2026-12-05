// The manual path and the runners share these operator steps, so the README's
// commands are the ones the automated proofs run. REFERENCE_YAML_MODULE names
// the yaml package entry point, as for the other recipe tests.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync,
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
  for (const name of ['runtime-database-url', 'database-ca', 'audit-key', 'cursor-key']) {
    assert.equal(statSync(join(runtime, 'secrets', name)).mode & 0o777, 0o600, name)
  }
  for (const name of ['admin-database-url', 'migration-database-url']) {
    assert.equal(existsSync(join(runtime, 'secrets', name)), false, name)
  }
  const again = spawnSync('bash', [join(recipe, 'stage-runtime.sh'), root, 'breg'], { encoding: 'utf8' })
  assert.notEqual(again.status, 0, 'Staging refuses an existing serving copy.')
})

test('the reviewed-notice runner proves backup and restore after the token check and before the receipt', () => {
  const runner = readFileSync(join(recipe, 'tests/run-reviewed-notice.sh'), 'utf8')
  const call = runner.indexOf('bash "$recipe/tests/backup-restore.sh" "$project" "$REFERENCE_CONFIG" "$scratch" ' +
    '"$REFERENCE_ISSUER_PORT" \\\n  "${compose[@]}" >"$scratch/backup-restore.log" 2>&1')
  assert.notEqual(call, -1, 'The runner calls backup-restore.sh with its project, inputs, scratch, issuer port and Compose.')
  assert.ok(runner.indexOf("phase 'check logs and audit files carry no token'") < call,
    'The token check reads the journey logs before the restore replaces the containers.')
  assert.ok(call < runner.indexOf('>"$proof" <<\'JS\''), 'A failed restore leaves no receipt.')
})

test('the restore check reads and writes the private inputs as root on Linux, as the README does', () => {
  const script = readFileSync(join(recipe, 'tests/backup-restore.sh'), 'utf8')
  assert.match(script, /if \[\[ "\$\(uname -s\)" == Linux \]\]; then sudo -n tar "\$@"; else tar "\$@"; fi/)
  const readme = readFileSync(join(recipe, 'README.md'), 'utf8')
  const backup = 'tar -C "$REFERENCE_CONFIG" --exclude "./relay/*" --exclude "./products-relay/*" --exclude "./functions/*" --exclude "./doors/*" --dereference --numeric-owner -cpzf "$backup/reference-config.tgz" .'
  assert.ok(readme.includes('\nsudo ' + backup + '\n'), 'The README stores a linked input as its contents.')
  assert.ok(script.includes('\nas_root_' + backup + '\n'), 'The restore check archives the inputs as the README does.')
  assert.match(script, /\nas_root_tar -C "\$REFERENCE_CONFIG" --numeric-owner -xpzf "\$backup\/reference-config\.tgz"\n/)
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
    writeFileSync(join(release, 'bregctl'), 'bregctl executable\n', { mode: 0o755 })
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
    mkdirSync(existing, { mode: 0o755 })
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
  assert.match(section, /\nPROJECT=reviewed-notice\n/)
  assert.doesNotMatch(section, /REGISTRY_FUNCTIONS_BUNDLE|--build/,
    'The overlay has no bundle and no application image to build.')
  const { backup, restore } = outsideInputCommands(section)
  for (const command of [backup, restore,
    'tar -C "$REFERENCE_CONFIG" --exclude "./relay/*" --exclude "./products-relay/*" --exclude "./functions/*" --exclude "./doors/*" --dereference --numeric-owner -cpzf "$backup/reference-config.tgz" .',
    'tar -C "$REFERENCE_CONFIG" --numeric-owner -xpzf "$backup/reference-config.tgz"']) {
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
  assert.ok(script.includes('\n' + teardown + '\n'),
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
  const sockets = new Set(['edge.yaml', 'function-relay.yaml', 'upstreams.yaml'].flatMap(file =>
    readFileSync(join(recipe, file), 'utf8').match(/\/run\/(?:relay|products-relay|registry\/(?:doors|functions))\/[a-z-]+\.sock/gu) ?? []))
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
    { function: 'register-business', caller: 'coordinator', status: 400, input: 'synthetic value' },
    { function: 'Bearer synthetic', caller: 'coordinator', status: '401 synthetic' },
    { function: null, caller: 'coordinator', status: 404 },
    // A well-formed name the bundle does not serve, which function code could log.
    { function: 'synthetic-value', caller: 'coordinator', status: 200 },
  ]
  const run = spawnSync('jq', ['-c', program], { input: JSON.stringify(logged), encoding: 'utf8' })
  assert.equal(run.status, 0, run.stderr)
  assert.deepEqual(JSON.parse(run.stdout), [
    { function: 'register-business', caller: 'coordinator', status: 400 },
    { function: null, caller: 'coordinator', status: null },
    { function: null, caller: 'coordinator', status: 404 },
    { function: null, caller: 'coordinator', status: 200 },
  ])
  assert.match(runner, /printf 'Coordinator calls the reference host logged: %s\\n' "\$\(coordinator_outcomes\)" >&2/u)
  assert.doesNotMatch(runner, /"\$\(coordinator_calls\)" >&2/u)
})

// The probe waits for the host's Coordinator listener from the products' namespace, so the
// proof's one call never races the host's start.
test('the runner and the guide probe the Coordinator listener before the proof', () => {
  const runner = readFileSync(join(recipe, 'tests/run-reference.sh'), 'utf8')
  const serving = runner.indexOf('\nwait_for_serving || refuse ')
  const ready = runner.indexOf('"${run[@]}" --no-deps function-host-ready')
  const proof = runner.indexOf(' coordinator-proof ')
  assert.ok(serving !== -1 && serving < ready && ready < proof, 'The runner probes the listener between serving and the proof.')
  // The probe may retry after its own timeout, so it may log more than one refused call. They
  // all come before the run's one call, which is the last.
  const program = /^\s*coordinator_sequence='([^']+)'$/mu.exec(runner)?.[1]
  assert.ok(program, 'The runner names the Coordinator call sequence it requires.')
  assert.ok(runner.includes('coordinator_calls | jq -e "$coordinator_sequence" >/dev/null ||'), 'The runner checks the sequence.')
  // register-business refuses the run's call, which names no person, with 403.
  const call = status => ({ function: 'register-business', caller: 'coordinator', status })
  const accepts = calls => spawnSync('jq', ['-e', program], { input: JSON.stringify(calls), encoding: 'utf8' }).status === 0
  for (const calls of [[call(401), call(403)], [call(401), call(401), call(401), call(403)]]) {
    assert.ok(accepts(calls), JSON.stringify(calls))
  }
  for (const calls of [
    [], [call(403)], [call(401)], [call(401), call(403), call(403)], [call(403), call(401)],
    [call(401), call(401), call(403), call(401)], [call(401), { ...call(403), function: null }],
    [{ ...call(401), function: null }, call(403)], [call(401), { ...call(403), input: 'synthetic' }],
    [call(401), call(404), call(403)], [call(401), call(400)], [call(401), call(200)],
  ]) {
    assert.ok(!accepts(calls), JSON.stringify(calls))
  }
  const readme = readFileSync(join(recipe, 'README.md'), 'utf8')
  const guideReady = readme.indexOf('\ntimeout --kill-after=5s 45s "${compose[@]}" run -T --rm --no-deps function-host-ready\n')
  const guideProof = readme.indexOf('\ntimeout --kill-after=5s 90s "${compose[@]}" run -T --rm --no-deps coordinator-proof\n')
  assert.ok(guideReady !== -1 && guideReady < guideProof, 'The guide probes the listener before the proof.')
})

test('the Coordinator proof runs once the reference host serves', () => {
  const runner = readFileSync(join(recipe, 'tests/run-reference.sh'), 'utf8')
  const serving = runner.indexOf('\nwait_for_serving || refuse ')
  const proof = runner.indexOf(' coordinator-proof ')
  assert.notEqual(serving, -1, 'The runner waits for the host to serve.')
  assert.notEqual(proof, -1, 'The runner runs the Coordinator proof.')
  assert.ok(serving < proof, 'The proof calls the host only after its listeners answer.')
})

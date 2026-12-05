// The manual path and the runners share these operator steps, so the README's
// commands are the ones the automated proofs run. REFERENCE_YAML_MODULE names
// the yaml package entry point, as for the other recipe tests.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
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
  const backup = 'tar -C "$REFERENCE_CONFIG" --exclude "./relay/*" --dereference -cpzf "$backup/reference-config.tgz" .'
  assert.ok(readme.includes('\nsudo ' + backup + '\n'), 'The README stores a linked input as its contents.')
  assert.ok(script.includes('\nas_root_' + backup + '\n'), 'The restore check archives the inputs as the README does.')
  assert.match(script, /\nas_root_tar -C "\$REFERENCE_CONFIG" -xpzf "\$backup\/reference-config\.tgz"\n/)
  assert.doesNotMatch(script, /\ntar -C "\$REFERENCE_CONFIG"/)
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

test('the restore check tears down and recreates the instance with the README commands', () => {
  const readme = readFileSync(join(recipe, 'README.md'), 'utf8')
  const script = readFileSync(join(recipe, 'tests/backup-restore.sh'), 'utf8')
  const teardown = '"${compose[@]}" --profile setup down --volumes --remove-orphans --rmi local'
  assert.ok(readme.includes('\n' + teardown + '\n'), 'The README removes the instance with this command.')
  assert.ok(script.includes('\n' + teardown + '\n'),
    'The restore check removes the locally built image as the README does, so a restore must rebuild it.')
  const create = /\n("\$\{compose\[@\]\}" create[^\n]*)\n/
  const restored = create.exec(readme.slice(readme.indexOf('To restore, start from no instance')))
  assert.ok(restored, 'The README restore creates the project.')
  assert.ok(script.includes('\n' + restored[1] + '\n'), 'The restore check creates the project as the README does.')
  assert.doesNotMatch(restored[1], /--no-build/, 'A restore on a new host has no application image to reuse.')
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

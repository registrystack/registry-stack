import { strict as assert } from 'node:assert'
import { createHash } from 'node:crypto'
import { lstat, mkdir, mkdtemp, readFile, readdir, realpath, rm, stat, symlink, writeFile } from 'node:fs/promises'
import { SocketAddress } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { configure, prepareRuntimeConfig, versionLine } from '../config.mjs'
import {
  collectConnectionMigrations,
  maximumMigrationFileBytes,
  packageConnectionMigrations,
  packagedMigrationsDirectory,
  projectManifestConnections,
  transactionControlStatement,
  validateManifestConnections,
  writeConnectionMigrations,
} from '../migrations.mjs'
import { transactionControlStatement as referenceTransactionControl } from '../../../../deploy/examples/business-registration/migrations.mjs'

const manifestItem = id => ({
  id,
  entry: 'functions/' + id + '.mjs',
  secrets: [],
  timeoutSeconds: 10,
  bodyBytes: 1048576,
  concurrency: { perCaller: 8, total: 32 },
})

async function makeConfigureFixture(t, root, connections) {
  const declaration = 'fixture declaration\n'
  const declarationDigest = createHash('sha256').update(declaration).digest('hex')
  const deployment = join(root, 'service.yaml')
  const keyFile = join(root, 'function-host-key')
  const caFile = join(root, 'postgres-ca.crt')
  const credentialFile = join(root, 'connection-ledger')
  const runFile = join(root, 'application-run.json')

  await writeFile(deployment, declaration, { mode: 0o600 })
  await writeFile(keyFile, 'synthetic-run-function-host-key-0123456789\n', { mode: 0o600 })
  await writeFile(caFile, 'fixture CA', { mode: 0o600 })
  await writeFile(credentialFile, JSON.stringify({ user: 'app', password: 'secret' }), { mode: 0o600 })

  const artifact = {
    version: versionLine,
    declarationDigest,
    serviceId: 'permit-service',
    ...(connections !== undefined && { connections }),
    product: { id: 'permits', member: 'permits', audience: 'urn:preview', profile: 'reader' },
    routeProducts: [],
    preview: { page: '/', functions: ['draft'], actor: 'officer', breg: {} },
    functions: [
      { ...manifestItem('draft'), connections: [{ name: 'ledger', kind: 'postgres' }] },
    ],
    functionProducts: { draft: ['permits'] },
    machineFunctions: [],
    staticOutput: 'project/web/dist',
  }
  const loopbackHost = new SocketAddress().address
  const run = {
    schema: 'registry-stack.local-service-preview/v1',
    runId: 'fixture-run',
    origin: `http://${loopbackHost}:41001`,
    port: 41001,
    insecureLocal: true,
    breg: { baseUrl: `http://${loopbackHost}:41002`, audience: 'urn:preview' },
    preview: {
      productId: 'permits',
      profile: 'reader',
      declarationDigest,
      session: {
        publicOrigin: `http://${loopbackHost}:41004`,
        checkOrigin: `http://${loopbackHost}:41005`,
        passCheckOrigin: `http://${loopbackHost}:41006`,
        actorProfiles: { officer: 'reader' },
        products: { permits: { origin: `http://${loopbackHost}:41002`, actorProfiles: { officer: 'reader' } } },
      },
      functionHost: { port: 41003, keyFile },
      functionConnections: {
        ledger: { kind: 'postgres', port: 5432, database: 'ledger', caFile, credentialFile },
      },
    },
  }
  await writeFile(runFile, JSON.stringify(run), { mode: 0o600 })
  return { artifact, deployment, run, runFile }
}

test('packageConnectionMigrations copies validated regular SQL bytes in order to a relocatable bundle location', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'registry-migrations-pack-')))
  t.after(() => rm(root, { recursive: true }))
  const workspace = join(root, 'workspace')
  const ledgerDir = join(workspace, 'db', 'ledger-sql')
  const emptyDir = join(workspace, 'db', 'empty-sql')
  const bundle = join(root, 'bundle')
  await mkdir(ledgerDir, { recursive: true })
  await mkdir(emptyDir, { recursive: true })
  await mkdir(bundle, { mode: 0o700 })

  // Create files out of numeric order with exact bytes including UTF-8 and CRLF.
  const files = new Map([
    ['0010_add_index.sql', Buffer.from('CREATE INDEX items_idx ON items (id);\r\n')],
    ['0002_seed_roles.sql', Buffer.from('-- café\nINSERT INTO roles VALUES (1);\n')],
    ['0000_bootstrap.sql', Buffer.from('')],
    ['0100_audit-view_1.sql', Buffer.from('CREATE VIEW audit_v AS SELECT 1;\n')],
  ])
  for (const [name, bytes] of files) {
    await writeFile(join(ledgerDir, name), bytes)
  }

  const ordered = [
    '0000_bootstrap.sql',
    '0002_seed_roles.sql',
    '0010_add_index.sql',
    '0100_audit-view_1.sql',
  ]
  const planConnections = {
    ledger: { kind: 'postgres', migrations: { directory: ledgerDir, files: ordered } },
    empty: { kind: 'postgres', migrations: { directory: emptyDir, files: [] } },
    plain: { kind: 'postgres' },
    mainframe: { kind: 'tcp' },
  }

  const manifestConnections = await packageConnectionMigrations(planConnections, workspace, bundle)

  assert.deepEqual(manifestConnections, {
    ledger: {
      kind: 'postgres',
      migrations: { directory: 'migrations/ledger', files: ordered },
    },
    empty: {
      kind: 'postgres',
      migrations: { directory: 'migrations/empty', files: [] },
    },
    plain: { kind: 'postgres' },
    mainframe: { kind: 'tcp' },
  })
  // Relocatable manifest leaks no workspace path and does not mutate the plan.
  assert.equal(JSON.stringify(manifestConnections).includes(workspace), false)
  assert.equal(planConnections.ledger.migrations.directory, ledgerDir)
  assert.deepEqual(Object.keys(manifestConnections.plain), ['kind'])
  assert.deepEqual(Object.keys(manifestConnections.mainframe), ['kind'])

  // Packaged files sit outside project/ (static) and functions/ with exact regular-file bytes.
  assert.deepEqual(await readdir(bundle), ['migrations'])
  assert.deepEqual(await readdir(join(bundle, 'migrations')), ['ledger'])
  const packagedNames = (await readdir(join(bundle, 'migrations', 'ledger'))).sort()
  assert.deepEqual(packagedNames, ordered)
  for (const name of ordered) {
    const packagedPath = join(bundle, 'migrations', 'ledger', name)
    const info = await lstat(packagedPath)
    assert.equal(info.isFile(), true)
    assert.equal(info.isSymbolicLink(), false)
    assert.deepEqual(await readFile(packagedPath), files.get(name))
  }
  await assert.rejects(stat(join(bundle, 'migrations', 'empty')), { code: 'ENOENT' })
  await assert.rejects(stat(join(bundle, 'migrations', 'plain')), { code: 'ENOENT' })
  await assert.rejects(stat(join(bundle, 'migrations', 'mainframe')), { code: 'ENOENT' })

  assert.deepEqual(validateManifestConnections(manifestConnections), manifestConnections)
  assert.equal(packagedMigrationsDirectory('ledger'), 'migrations/ledger')

  // config.mjs accepts the packaged manifest connections without changing runtime mapping rules.
  const fixture = await makeConfigureFixture(t, root, manifestConnections)
  const configured = await configure({
    artifact: fixture.artifact,
    deployment: fixture.deployment,
    runFile: fixture.runFile,
  })
  assert.deepEqual(configured.preview.functionConnections, fixture.run.preview.functionConnections)
})

test('no-migrations plans stay byte-identical and create no migrations directory', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'registry-migrations-none-')))
  t.after(() => rm(root, { recursive: true }))
  const workspace = join(root, 'workspace')
  const bundleA = join(root, 'bundle-a')
  const bundleB = join(root, 'bundle-b')
  await mkdir(workspace, { recursive: true })
  await mkdir(bundleA, { mode: 0o700 })
  await mkdir(bundleB, { mode: 0o700 })

  assert.equal(projectManifestConnections(undefined), undefined)
  assert.equal(await packageConnectionMigrations(undefined, workspace, bundleA), undefined)
  assert.deepEqual(await readdir(bundleA), [])

  const plain = { ledger: { kind: 'postgres' }, mainframe: { kind: 'tcp' }, unused: { kind: 'tcp' } }
  const projected = await packageConnectionMigrations(plain, workspace, bundleB)
  assert.equal(JSON.stringify(projected), JSON.stringify(plain))
  assert.deepEqual(await readdir(bundleB), [])
})

test('packaged manifest and migration bytes are path-independent across workspace roots', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'registry-migrations-roots-')))
  t.after(() => rm(root, { recursive: true }))

  const buildUnder = async (label, subpath) => {
    const workspace = join(root, label, 'workspace')
    const migrationsDir = join(workspace, ...subpath)
    const bundle = join(root, label, 'bundle')
    await mkdir(migrationsDir, { recursive: true })
    await mkdir(bundle, { mode: 0o700 })
    await writeFile(join(migrationsDir, '0001_init.sql'), 'CREATE TABLE ledger (id int primary key);\n')
    await writeFile(join(migrationsDir, '0002_events.sql'), 'CREATE TABLE events (id int primary key);\n')
    const planConnections = {
      ledger: {
        kind: 'postgres',
        migrations: { directory: migrationsDir, files: ['0001_init.sql', '0002_events.sql'] },
      },
      mainframe: { kind: 'tcp' },
    }
    const manifestConnections = await packageConnectionMigrations(planConnections, workspace, bundle)
    return {
      bundle,
      manifestJson: JSON.stringify(manifestConnections),
      firstBytes: await readFile(join(bundle, 'migrations', 'ledger', '0001_init.sql')),
      secondBytes: await readFile(join(bundle, 'migrations', 'ledger', '0002_events.sql')),
    }
  }

  const alpha = await buildUnder('root-alpha', ['migrations', 'ledger'])
  const beta = await buildUnder('root-beta-longer-name', ['nested', 'sql', 'v1'])
  assert.equal(alpha.manifestJson, beta.manifestJson)
  assert.deepEqual(alpha.firstBytes, beta.firstBytes)
  assert.deepEqual(alpha.secondBytes, beta.secondBytes)
})

test('packaging refuses invalid kinds, unknown fields, duplicate versions, order errors, unexpected files, and symlinks', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'registry-migrations-refuse-')))
  t.after(() => rm(root, { recursive: true }))
  const workspace = join(root, 'workspace')
  const siblingWorkspace = join(root, 'workspace-sibling')
  const outsideDir = join(root, 'outside-migrations')
  const validDir = join(workspace, 'migrations', 'ledger')
  await mkdir(validDir, { recursive: true })
  await mkdir(join(siblingWorkspace, 'migrations'), { recursive: true })
  await mkdir(outsideDir, { recursive: true })
  await writeFile(join(validDir, '0001_init.sql'), 'SELECT 1;\n')
  await writeFile(join(validDir, '0002_next.sql'), 'SELECT 2;\n')
  await writeFile(join(siblingWorkspace, 'migrations', '0001_init.sql'), 'SELECT 1;\n')
  await writeFile(join(outsideDir, '0001_init.sql'), 'SELECT 1;\n')

  // Schema, kind, unknown field, filename, duplicate version, and order refusals.
  for (const [label, connections, pattern] of [
    ['null connections', null, /manifest connections/u],
    ['array connections', [], /manifest connections/u],
    ['unknown kind', { ledger: { kind: 'udp' } }, /manifest connections/u],
    ['extra field on postgres', { ledger: { kind: 'postgres', extra: true } }, /manifest connections/u],
    ['extra field on tcp', { mainframe: { kind: 'tcp', extra: true } }, /manifest connections/u],
    ['invalid connection name', { 'ledger-': { kind: 'postgres' } }, /manifest connections/u],
    ['underscore connection name', { _store: { kind: 'postgres' } }, /manifest connections/u],
    ['migrations on tcp', { mainframe: { kind: 'tcp', migrations: { directory: validDir, files: ['0001_init.sql'] } } }, /postgres/u],
    ['null migrations', { ledger: { kind: 'postgres', migrations: null } }, /manifest connections/u],
    ['array migrations', { ledger: { kind: 'postgres', migrations: [] } }, /manifest connections/u],
    ['unknown field in migrations', { ledger: { kind: 'postgres', migrations: { directory: validDir, files: [], extra: 1 } } }, /manifest connections/u],
    ['relative directory in plan', { ledger: { kind: 'postgres', migrations: { directory: 'migrations/ledger', files: [] } } }, /manifest connections/u],
    ['invalid filename README', { ledger: { kind: 'postgres', migrations: { directory: validDir, files: ['README.md'] } } }, /migration file name/u],
    ['invalid filename uppercase', { ledger: { kind: 'postgres', migrations: { directory: validDir, files: ['0001_Upper.sql'] } } }, /migration file name/u],
    ['invalid filename traversal', { ledger: { kind: 'postgres', migrations: { directory: validDir, files: ['../0001_init.sql'] } } }, /migration file name/u],
    ['invalid filename nested path', { ledger: { kind: 'postgres', migrations: { directory: validDir, files: ['sub/0001_init.sql'] } } }, /migration file name/u],
    ['duplicate version adjacent', { ledger: { kind: 'postgres', migrations: { directory: validDir, files: ['0001_alpha.sql', '0001_beta.sql'] } } }, /duplicate migration version 0001/u],
    ['duplicate version non-adjacent', { ledger: { kind: 'postgres', migrations: { directory: validDir, files: ['0001_alpha.sql', '0002_mid.sql', '0001_beta.sql'] } } }, /duplicate migration version 0001/u],
    ['duplicate exact filename', { ledger: { kind: 'postgres', migrations: { directory: validDir, files: ['0001_init.sql', '0001_init.sql'] } } }, /duplicate migration version 0001/u],
    ['out of ascending order', { ledger: { kind: 'postgres', migrations: { directory: validDir, files: ['0002_next.sql', '0001_init.sql'] } } }, /ascending version order/u],
  ]) {
    assert.throws(() => projectManifestConnections(connections), pattern, label)
    await assert.rejects(collectConnectionMigrations(connections, workspace), pattern, label)
  }

  // Workspace containment, non-canonical paths, symlinks, and missing directory refusals.
  const regularFile = join(workspace, 'not-a-dir.sql')
  await writeFile(regularFile, 'SELECT 1;\n')
  const escapeLink = join(workspace, 'escape-link')
  const internalLink = join(workspace, 'internal-link')
  await symlink(outsideDir, escapeLink)
  await symlink(validDir, internalLink)

  for (const [label, directory] of [
    ['outside workspace', outsideDir],
    ['sibling prefix workspace', join(siblingWorkspace, 'migrations')],
    ['workspace root itself', workspace],
    ['non-canonical dotdot', join(workspace, 'migrations', '..', 'migrations', 'ledger')],
    ['trailing slash', validDir + '/'],
    ['symlink escaping workspace', escapeLink],
    ['symlink inside workspace', internalLink],
    ['regular file instead of dir', regularFile],
    ['missing directory', join(workspace, 'migrations', 'missing')],
  ]) {
    await assert.rejects(
      collectConnectionMigrations(
        { ledger: { kind: 'postgres', migrations: { directory, files: ['0001_init.sql'] } } },
        workspace,
      ),
      /migrations directory|canonical directory|inside the workspace/iu,
      label,
    )
  }

  // Unexpected file on disk (both invalid name and unlisted valid SQL name) and missing file.
  const extraFileDir = join(workspace, 'migrations', 'extra')
  await mkdir(extraFileDir, { recursive: true })
  await writeFile(join(extraFileDir, '0001_init.sql'), 'SELECT 1;\n')
  await writeFile(join(extraFileDir, 'README.md'), 'docs\n')
  await assert.rejects(
    collectConnectionMigrations(
      { ledger: { kind: 'postgres', migrations: { directory: extraFileDir, files: ['0001_init.sql'] } } },
      workspace,
    ),
    /Unexpected file README\.md/u,
  )

  const unlistedSqlDir = join(workspace, 'migrations', 'unlisted')
  await mkdir(unlistedSqlDir, { recursive: true })
  await writeFile(join(unlistedSqlDir, '0001_init.sql'), 'SELECT 1;\n')
  await writeFile(join(unlistedSqlDir, '0002_unlisted.sql'), 'SELECT 2;\n')
  await assert.rejects(
    collectConnectionMigrations(
      { ledger: { kind: 'postgres', migrations: { directory: unlistedSqlDir, files: ['0001_init.sql'] } } },
      workspace,
    ),
    /Unexpected file 0002_unlisted\.sql/u,
  )

  // Empty declared list still refuses unexpected files in the directory.
  await assert.rejects(
    collectConnectionMigrations(
      { ledger: { kind: 'postgres', migrations: { directory: unlistedSqlDir, files: [] } } },
      workspace,
    ),
    /Unexpected file/u,
  )

  // Declared file missing on disk.
  await assert.rejects(
    collectConnectionMigrations(
      { ledger: { kind: 'postgres', migrations: { directory: validDir, files: ['0001_init.sql', '0002_next.sql', '0003_missing.sql'] } } },
      workspace,
    ),
    /Missing migration file 0003_missing\.sql/u,
  )

  // Symlinked SQL file inside migrations directory.
  const linkedFileDir = join(workspace, 'migrations', 'linked-file')
  await mkdir(linkedFileDir, { recursive: true })
  await symlink(join(validDir, '0001_init.sql'), join(linkedFileDir, '0001_init.sql'))
  await assert.rejects(
    collectConnectionMigrations(
      { ledger: { kind: 'postgres', migrations: { directory: linkedFileDir, files: ['0001_init.sql'] } } },
      workspace,
    ),
    /regular SQL files/u,
  )

  // Subdirectory inside migrations directory (even if named like a migration).
  const subdirDir = join(workspace, 'migrations', 'nested-dir')
  await mkdir(join(subdirDir, '0001_nested.sql'), { recursive: true })
  await assert.rejects(
    collectConnectionMigrations(
      { ledger: { kind: 'postgres', migrations: { directory: subdirDir, files: ['0001_nested.sql'] } } },
      workspace,
    ),
    /regular SQL files/u,
  )

  // Destination safety: refuse symlinked bundle directory or pre-existing migrations symlink.
  const collected = await collectConnectionMigrations(
    { ledger: { kind: 'postgres', migrations: { directory: validDir, files: ['0001_init.sql', '0002_next.sql'] } } },
    workspace,
  )
  const realBundle = join(root, 'real-bundle')
  const linkBundle = join(root, 'link-bundle')
  await mkdir(realBundle, { mode: 0o700 })
  await symlink(realBundle, linkBundle)
  await assert.rejects(writeConnectionMigrations(collected, linkBundle), /bundle directory/iu)
  assert.deepEqual(await readdir(realBundle), [])

  const targetOutside = join(root, 'target-outside')
  await mkdir(targetOutside, { mode: 0o700 })
  await symlink(targetOutside, join(realBundle, 'migrations'))
  await assert.rejects(writeConnectionMigrations(collected, realBundle))
  assert.deepEqual(await readdir(targetOutside), [])
})

test('config.mjs validates packaged migration destinations and filenames in manifests', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'registry-migrations-config-')))
  t.after(() => rm(root, { recursive: true }))

  const validConnections = {
    ledger: {
      kind: 'postgres',
      migrations: { directory: 'migrations/ledger', files: ['0001_init.sql', '0002_more.sql'] },
    },
    unused: {
      kind: 'postgres',
      migrations: { directory: 'migrations/unused', files: [] },
    },
    mainframe: { kind: 'tcp' },
  }
  const { artifact, deployment, run, runFile } = await makeConfigureFixture(t, root, validConnections)
  await prepareRuntimeConfig({ artifact, deployment, run })
  await configure({ artifact, deployment, runFile })

  const invalidCases = [
    ['tcp with migrations', { ...validConnections, mainframe: { kind: 'tcp', migrations: { directory: 'migrations/mainframe', files: [] } } }],
    ['unknown field on connection', { ...validConnections, ledger: { ...validConnections.ledger, extra: true } }],
    ['unknown field in migrations', { ...validConnections, ledger: { kind: 'postgres', migrations: { directory: 'migrations/ledger', files: [], extra: true } } }],
    ['missing files field', { ...validConnections, ledger: { kind: 'postgres', migrations: { directory: 'migrations/ledger' } } }],
    ['missing directory field', { ...validConnections, ledger: { kind: 'postgres', migrations: { files: [] } } }],
    ['absolute directory', { ...validConnections, ledger: { kind: 'postgres', migrations: { directory: '/workspace/migrations/ledger', files: ['0001_init.sql'] } } }],
    ['traversal directory', { ...validConnections, ledger: { kind: 'postgres', migrations: { directory: '../migrations/ledger', files: ['0001_init.sql'] } } }],
    ['dotdot inside directory', { ...validConnections, ledger: { kind: 'postgres', migrations: { directory: 'migrations/../ledger', files: ['0001_init.sql'] } } }],
    ['dot prefix directory', { ...validConnections, ledger: { kind: 'postgres', migrations: { directory: './migrations/ledger', files: ['0001_init.sql'] } } }],
    ['trailing slash directory', { ...validConnections, ledger: { kind: 'postgres', migrations: { directory: 'migrations/ledger/', files: ['0001_init.sql'] } } }],
    ['wrong connection directory', { ...validConnections, ledger: { kind: 'postgres', migrations: { directory: 'migrations/other', files: ['0001_init.sql'] } } }],
    ['static path directory', { ...validConnections, ledger: { kind: 'postgres', migrations: { directory: 'project/web/dist', files: ['0001_init.sql'] } } }],
    ['function path directory', { ...validConnections, ledger: { kind: 'postgres', migrations: { directory: 'functions/draft', files: ['0001_init.sql'] } } }],
    ['invalid filename', { ...validConnections, ledger: { kind: 'postgres', migrations: { directory: 'migrations/ledger', files: ['0001_Bad.sql'] } } }],
    ['filename traversal', { ...validConnections, ledger: { kind: 'postgres', migrations: { directory: 'migrations/ledger', files: ['../0001_init.sql'] } } }],
    ['duplicate version', { ...validConnections, ledger: { kind: 'postgres', migrations: { directory: 'migrations/ledger', files: ['0001_a.sql', '0001_b.sql'] } } }],
    ['out of order files', { ...validConnections, ledger: { kind: 'postgres', migrations: { directory: 'migrations/ledger', files: ['0002_b.sql', '0001_a.sql'] } } }],
    ['non-array files', { ...validConnections, ledger: { kind: 'postgres', migrations: { directory: 'migrations/ledger', files: '0001_init.sql' } } }],
    ['null migrations', { ...validConnections, ledger: { kind: 'postgres', migrations: null } }],
    ['invalid unused connection migrations', { ...validConnections, unused: { kind: 'postgres', migrations: { directory: 'migrations/ledger', files: [] } } }],
  ]

  for (const [label, connections] of invalidCases) {
    await assert.rejects(
      configure({ artifact: { ...artifact, connections }, deployment, runFile }),
      /manifest connections/u,
      label,
    )
  }
})

test('packaging accepts a migration file of exactly 1 MiB and refuses one byte more before staging', async t => {
  assert.equal(maximumMigrationFileBytes, 1024 * 1024)
  const root = await realpath(await mkdtemp(join(tmpdir(), 'registry-migrations-size-')))
  t.after(() => rm(root, { recursive: true }))
  const workspace = join(root, 'workspace')
  const ledgerDir = join(workspace, 'migrations', 'ledger')
  await mkdir(ledgerDir, { recursive: true })
  const largest = Buffer.alloc(maximumMigrationFileBytes, ' ')
  largest.write('SELECT 1;\n')
  await writeFile(join(ledgerDir, '0001_largest.sql'), largest)
  const plan = files => ({ ledger: { kind: 'postgres', migrations: { directory: ledgerDir, files } } })

  const accepted = join(root, 'accepted')
  await mkdir(accepted, { mode: 0o700 })
  await packageConnectionMigrations(plan(['0001_largest.sql']), workspace, accepted)
  assert.deepEqual(await readFile(join(accepted, 'migrations', 'ledger', '0001_largest.sql')), largest)

  await writeFile(join(ledgerDir, '0002_beyond.sql'), Buffer.alloc(maximumMigrationFileBytes + 1, ' '))
  const refused = join(root, 'refused')
  await mkdir(refused, { mode: 0o700 })
  await assert.rejects(
    packageConnectionMigrations(plan(['0001_largest.sql', '0002_beyond.sql']), workspace, refused),
    { message: 'Migration file 0002_beyond.sql for connection ledger exceeds 1048576 bytes (1 MiB). Split it into smaller numbered files.' },
  )
  assert.deepEqual(await readdir(refused), [])
})

// [SQL, the transaction control statement found or null], for this preview and the reference host.
const transactionControlCases = [
  ['BEGIN;\nCREATE TABLE t (id int);\nCOMMIT;\n', 'BEGIN'],
  ['begin work;', 'BEGIN'],
  ['START TRANSACTION;', 'START TRANSACTION'],
  ['CREATE TABLE t (id int);\nCOMMIT;\nSELECT missing_column FROM t;\n', 'COMMIT'],
  ['CREATE TABLE t (id int); END;', 'END'],
  ['ROLLBACK', 'ROLLBACK'],
  ['ABORT;', 'ABORT'],
  ['SAVEPOINT s;', 'SAVEPOINT'],
  ['RELEASE s;', 'RELEASE'],
  ["PREPARE TRANSACTION 'seed';", 'PREPARE TRANSACTION'],
  ["COMMIT PREPARED 'seed';", 'COMMIT PREPARED'],
  ["ROLLBACK PREPARED 'seed';", 'ROLLBACK PREPARED'],
  ['/* lead */ -- note\n  commit ;', 'COMMIT'],
  ["SELECT 'a'';' ; COMMIT", 'COMMIT'],
  ['SELECT $$;$$; commit;', 'COMMIT'],
  ['', null],
  ['-- BEGIN;\nCREATE TABLE t (id int);\n', null],
  ['/* COMMIT; /* nested */ ROLLBACK; */ SELECT 1;', null],
  ["INSERT INTO notes VALUES ('COMMIT; BEGIN');", null],
  ["INSERT INTO notes VALUES (E'it\\'s; COMMIT');", null],
  ['CREATE TABLE "commit" (id int); SELECT * FROM "x"";commit";', null],
  ['CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql AS $$ BEGIN PERFORM 1; COMMIT; END $$;', null],
  ["DO $body$ BEGIN RAISE NOTICE 'x;'; END $body$;", null],
  ['CREATE FUNCTION g() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT CASE WHEN true THEN 1 END; SELECT 2; END;', null],
  ['PREPARE q AS SELECT 1; EXECUTE q; DEALLOCATE q;', null],
  ['CREATE TABLE t (begin_at date, commit_id int, "end" int);', null],
  ['SELECT a$b$c FROM t; COMMENT ON TABLE t IS $x$ COMMIT; $x$;', null],
]

test('the preview finds transaction control exactly where the reference host does', () => {
  for (const [sql, expected] of transactionControlCases) {
    assert.equal(transactionControlStatement(sql), expected, JSON.stringify(sql))
    assert.equal(referenceTransactionControl(sql), expected, JSON.stringify(sql))
  }
})

test('packaging refuses a migration file with its own transaction control and stages nothing', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'registry-migrations-control-')))
  t.after(() => rm(root, { recursive: true }))
  const workspace = join(root, 'workspace')
  const ledgerDir = join(workspace, 'migrations', 'ledger')
  await mkdir(ledgerDir, { recursive: true })
  await writeFile(join(ledgerDir, '0001_init.sql'), 'CREATE TABLE items (id int);\n')
  await writeFile(join(ledgerDir, '0002_seed.sql'), 'INSERT INTO items VALUES (1);\nCOMMIT;\n')
  const bundle = join(root, 'bundle')
  await mkdir(bundle, { mode: 0o700 })
  const plan = { ledger: { kind: 'postgres', migrations: { directory: ledgerDir, files: ['0001_init.sql', '0002_seed.sql'] } } }
  await assert.rejects(packageConnectionMigrations(plan, workspace, bundle), {
    message: 'Migration file 0002_seed.sql for connection ledger contains COMMIT. Each migration file runs in one transaction the runner opens and commits, so leave transaction control out of migration files.',
  })
  assert.deepEqual(await readdir(bundle), [])
})

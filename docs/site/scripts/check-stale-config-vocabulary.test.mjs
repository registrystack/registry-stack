import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const scriptDir = dirname(fileURLToPath(import.meta.url));
const gate = resolve(scriptDir, 'check-stale-config-vocabulary.sh');

// A fixture copy of the Retired spellings table the gate reads from the
// configuration conventions.
const conventions = `# Conventions

**Retired spellings.** Both checks refuse these.

| Retired spelling | Replacement | Retired by |
|---|---|---|
| \`selectorProfiles\` | \`lookups\` | CFG-NAME-5 |
| \`bregctl dev\` | \`rstack dev\` | Platform |
| \`databaseInitializationEnvironment\` | none: delete the key | BReg |
| \`requestTimeoutSeconds\` | \`requestTimeoutMilliseconds\` | CFG-NAME-5 |
| \`retainDays\` | \`retentionDays\` | CFG-NAME-5 |
| \`selectorProfile\` | \`lookup\` | CFG-NAME-5 |

**Not refused.**
`;

async function runGate(root, conventionsFile = join(root, 'CONFIG-CONVENTIONS.md')) {
  try {
    const { stdout, stderr } = await execFileAsync('bash', [gate], {
      env: { ...process.env, CONFIG_VOCABULARY_ROOT: root, CONFIG_CONVENTIONS_FILE: conventionsFile },
    });
    return { code: 0, output: `${stdout}${stderr}` };
  } catch (error) {
    return { code: error.code ?? 1, output: `${error.stdout}${error.stderr}` };
  }
}

// Build a minimal docs-site tree. `pages` maps a path relative to the tree
// root to its contents; `baseline` lists the pending-rewrite page paths.
async function withFixture({ pages = {}, baseline = [] }, check) {
  const root = await mkdtemp(join(tmpdir(), 'config-vocabulary-'));
  try {
    await mkdir(join(root, 'src/content/docs'), { recursive: true });
    await mkdir(join(root, 'src/data'), { recursive: true });
    await mkdir(join(root, 'scripts'), { recursive: true });
    await writeFile(join(root, 'README.md'), '# Fixture\n');
    await writeFile(join(root, 'CONFIG-CONVENTIONS.md'), conventions);
    await writeFile(
      join(root, 'scripts/check-stale-config-vocabulary.baseline'),
      `# fixture baseline\n${baseline.map((page) => `${page} # PR 2\n`).join('')}`,
    );
    for (const [page, text] of Object.entries(pages)) {
      await mkdir(dirname(join(root, page)), { recursive: true });
      await writeFile(join(root, page), text);
    }
    await check(root);
  } finally {
    await rm(root, { recursive: true });
  }
}

const bregPage = 'src/content/docs/configure/breg-access.mdx';

test('a clean tree passes', async () => {
  await withFixture({ pages: { [bregPage]: 'A profile grants a Record type.\n' } }, async (root) => {
    const result = await runGate(root);
    assert.equal(result.code, 0, result.output);
  });
});

test('a retired word on a BReg page outside the baseline fails', async () => {
  await withFixture(
    { pages: { [bregPage]: 'Intro.\nEach entity has fields.\n' } },
    async (root) => {
      const result = await runGate(root);
      assert.equal(result.code, 1, result.output);
      assert.match(result.output, /configure\/breg-access\.mdx:2: Each entity has fields\./u);
      assert.match(result.output, /retired vocabulary found/u);
    },
  );
});

test('a retired spelling refused on every page fails on a non-BReg page', async () => {
  await withFixture(
    { pages: { 'src/content/docs/start/casework.mdx': 'Call `createChangeRequest` first.\n' } },
    async (root) => {
      const result = await runGate(root);
      assert.equal(result.code, 1, result.output);
      assert.match(result.output, /start\/casework\.mdx:1:/u);
    },
  );
});

test('a retired word on a baselined page passes with a reported count', async () => {
  await withFixture(
    {
      pages: { [bregPage]: 'Each entity has fields.\nA change request waits.\nClean line.\n' },
      baseline: [bregPage],
    },
    async (root) => {
      const result = await runGate(root);
      assert.equal(result.code, 0, result.output);
      assert.match(
        result.output,
        /pending rewrite: src\/content\/docs\/configure\/breg-access\.mdx: 2 line\(s\) with retired vocabulary/u,
      );
    },
  );
});

test('a clean baselined page is reported as removable and passes', async () => {
  await withFixture(
    { pages: { [bregPage]: 'A Record type has fields.\n' }, baseline: [bregPage] },
    async (root) => {
      const result = await runGate(root);
      assert.equal(result.code, 0, result.output);
      assert.match(result.output, /breg-access\.mdx: clean; remove it from the baseline/u);
    },
  );
});

test('allowances pass on BReg and cross-product pages', async () => {
  await withFixture(
    {
      pages: {
        'src/content/docs/reference/breg-api.mdx': [
          '| `meta.recordTypeIdentifier` | string | The Record type identifier. |',
          '`etag` is the strong entity tag a later patch must present.',
          'See [Actions and Proposals](../../configure/breg-change-control/).',
          '{/* Evidence: crates/registry-breg/src/compiler.rs, compile_entities() */}',
          'A DHIS2 `trackedEntity` and its `tracked_entity_id` selector.',
          '',
        ].join('\n'),
        'src/content/docs/tutorials/connect-an-institution-source.mdx': [
          'OpenCRVS returns the registered entity and its `trackingId`.',
          '  --data-binary @.evidence/requests/opencrvs-parent/request.json \\',
          '',
        ].join('\n'),
        'src/content/docs/explanation/how-evidence-works.mdx':
          'The `audience-scoped-entity-reference` value form identifies a related entity.\n',
      },
    },
    async (root) => {
      const result = await runGate(root);
      assert.equal(result.code, 0, result.output);
    },
  );
});

test('BReg pages refer to caBundleRef for database trust', async () => {
  await withFixture(
    {
      pages: {
        'src/content/docs/operate/breg.mdx': 'Set `SSL_CERT_FILE` to the PEM bundle.\n',
      },
    },
    async (root) => {
      const result = await runGate(root);
      assert.equal(result.code, 1, result.output);
      assert.match(result.output, /operate\/breg\.mdx:1:/u);
    },
  );
});

test('retired type names in camel case fail on any page', async () => {
  for (const name of ['ChangeRequest', 'BRegLifecycleAction', 'BRegLifecycleAuthority']) {
    await withFixture(
      { pages: { 'src/content/docs/reference/client-api.mdx': `The \`${name}\` type.\n` } },
      async (root) => {
        const result = await runGate(root);
        assert.equal(result.code, 1, result.output);
        assert.match(result.output, new RegExp(name));
      },
    );
  }
});

test('retired Evidence and Casework spellings fail on any page', async () => {
  const lines = {
    'src/content/docs/start/evidence.mdx': 'Open the authoring workspace.\n',
    'src/content/docs/explanation/how-evidence-works.mdx': 'Each definition answers one bounded question.\n',
    'src/content/docs/explanation/how-casework-works.mdx': 'Casework owns the review round.\n',
  };
  for (const [page, text] of Object.entries(lines)) {
    await withFixture({ pages: { [page]: text } }, async (root) => {
      const result = await runGate(root);
      assert.equal(result.code, 1, result.output);
      assert.ok(result.output.includes(`${page}:1:`), result.output);
    });
  }
});

test('a pending BReg rewrite cannot hide retired Evidence or Casework terminology', async () => {
  const projectData = 'src/data/projects.yaml';
  await withFixture(
    {
      pages: {
        [bregPage]: 'Each entity has fields.\nCasework owns the review round.\n',
        [projectData]: 'role: Evidence answers one bounded question.\n',
      },
      baseline: [bregPage, projectData],
    },
    async (root) => {
      const result = await runGate(root);
      assert.equal(result.code, 1, result.output);
      assert.ok(result.output.includes(`${bregPage}:2:`), result.output);
      assert.ok(result.output.includes(`${projectData}:1:`), result.output);
      assert.match(result.output, /breg-access\.mdx: 1 line\(s\) with retired vocabulary/u);
    },
  );
});

test('an approved specification page keeps the words it was approved with', async () => {
  await withFixture(
    { pages: { 'src/content/docs/spec/rs-arc-g.mdx': 'Casework holds one review round.\n' } },
    async (root) => {
      const result = await runGate(root);
      assert.equal(result.code, 0, result.output);
    },
  );
});

test('the existing stale configuration patterns still fail', async () => {
  await withFixture(
    { pages: { 'src/content/docs/reference/evidence-configuration.mdx': 'Set `webhook.destinationId`.\n' } },
    async (root) => {
      const result = await runGate(root);
      assert.equal(result.code, 1, result.output);
      assert.match(result.output, /stale config vocabulary found/u);
    },
  );
});

test('a retired spelling from the conventions table fails on any page', async () => {
  const page = 'src/content/docs/operate/run.mdx';
  await withFixture(
    { pages: { [page]: 'Run `bregctl dev start demo`.\nDeclare `selectorProfiles` in the project.\n' } },
    async (root) => {
      const result = await runGate(root);
      assert.equal(result.code, 1, result.output);
      assert.match(result.output, /operate\/run\.mdx:1: Run `bregctl dev start demo`\./u);
      assert.match(result.output, /operate\/run\.mdx:2: Declare `selectorProfiles` in the project\./u);
    },
  );
});

test('a migration note may name a retired spelling', async () => {
  const page = 'src/content/docs/operate/upgrade.mdx';
  const text = [
    'Rename `selectorProfiles` to `lookups`.',
    'Delete the retired `databaseInitializationEnvironment` key.',
    'The removed `bregctl dev` command has no flags.',
    '- `audit.retainDays`, now `audit.retentionDays`',
    'Use `rstack dev` where you used `bregctl dev`.',
    'A `bregctl dev-state` file and `selectorProfilesUsed` are other words.',
    '',
  ].join('\n');
  await withFixture({ pages: { [page]: text } }, async (root) => {
    const result = await runGate(root);
    assert.equal(result.code, 0, result.output);
  });
});

test('a retired spelling on a baselined page is counted, not refused', async () => {
  const page = 'src/content/docs/operate/old.mdx';
  await withFixture(
    { pages: { [page]: 'Declare `selectorProfiles`.\n' }, baseline: [page] },
    async (root) => {
      const result = await runGate(root);
      assert.equal(result.code, 0, result.output);
      assert.match(result.output, /pending rewrite: src\/content\/docs\/operate\/old\.mdx: 1 line\(s\)/u);
    },
  );
});

test('the gate refuses to run without the conventions table', async () => {
  await withFixture({}, async (root) => {
    const missing = await runGate(root, join(root, 'absent.md'));
    assert.equal(missing.code, 2, missing.output);
    assert.match(missing.output, /configuration conventions not found/u);
    await writeFile(join(root, 'CONFIG-CONVENTIONS.md'), '# Conventions\n');
    const empty = await runGate(root);
    assert.equal(empty.code, 2, empty.output);
    assert.match(empty.output, /no Retired spellings table found/u);
  });
});

test('teaching prose with a migration word after the spelling still fails', async () => {
  const page = 'src/content/docs/operate/probe.mdx';
  const lines = [
    'Requests that run past `requestTimeoutSeconds` are refused with `504`.',
    'Declare a `selectorProfile` for each lookup the definition needs.',
    'Set `retainDays: 30`, older audit files are removed at rotation.',
    '`bregctl dev start` replaces any running stack.',
  ];
  await withFixture({ pages: { [page]: `${lines.join('\n')}\n` } }, async (root) => {
    const result = await runGate(root);
    assert.equal(result.code, 1, result.output);
    for (const [index, line] of lines.entries()) {
      assert.ok(result.output.includes(`operate/probe.mdx:${index + 1}: ${line}`), result.output);
    }
  });
});

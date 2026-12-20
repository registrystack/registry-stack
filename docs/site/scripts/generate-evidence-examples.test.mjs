import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join } from 'node:path';
import { test } from 'node:test';
import * as tar from 'tar';
import {
  packageExamples,
  exampleFiles,
  packageSourceRecipes,
  sourceRecipeFiles,
} from './generate-evidence-examples.mjs';

test('examples archive is repeatable and contains only reviewed inputs', async () => {
  const root = await mkdtemp(join(tmpdir(), 'evidence-examples-archive-'));
  try {
    for (const path of exampleFiles) {
      await mkdir(dirname(join(root, path)), { recursive: true });
      await writeFile(join(root, path), `reviewed ${path}\n`);
    }
    await mkdir(join(root, 'standalone/.generated/secrets'), { recursive: true });
    await writeFile(join(root, 'standalone/.generated/secrets/signing-key'), 'MUST NOT BE PACKAGED');
    await mkdir(join(root, 'standalone/__pycache__'), { recursive: true });
    await writeFile(join(root, 'standalone/__pycache__/serve-source.cpython-311.pyc'), 'MUST NOT BE PACKAGED');
    await packageExamples(root, join(root, 'first.tar.gz'));
    await packageExamples(root, join(root, 'second.tar.gz'));
    assert.deepEqual(await readFile(join(root, 'first.tar.gz')), await readFile(join(root, 'second.tar.gz')));
    const entries = [];
    await tar.list({ file: join(root, 'first.tar.gz'), onEntry: entry => { entries.push(entry.path); } });
    assert.deepEqual(entries, exampleFiles);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('the inventory names every file of the maintained example projects', async () => {
  const site = join(dirname(new URL(import.meta.url).pathname), '..');
  const examples = join(site, '../../products/evidence/examples');
  const { readdir } = await import('node:fs/promises');
  const found = [];
  for (const project of ['age-check-client', 'fhir', 'standalone', 'linked-lookups']) {
    for (const entry of await readdir(join(examples, project), { recursive: true, withFileTypes: true })) {
      if (!entry.isFile()) continue;
      const relative = join(entry.parentPath, entry.name).slice(examples.length + 1);
      if (relative.includes('/.generated/') || relative.includes('/.evidence/') || relative.includes('/__pycache__/')) continue;
      found.push(relative);
    }
  }
  assert.deepEqual(found.sort(), exampleFiles);
});

test('source recipes archive is repeatable and excludes private local state', async () => {
  const root = await mkdtemp(join(tmpdir(), 'evidence-source-recipes-archive-'));
  try {
    for (const path of sourceRecipeFiles) {
      await mkdir(dirname(join(root, path)), { recursive: true });
      await writeFile(join(root, path), `reviewed ${path}\n`);
    }
    await mkdir(join(root, 'dhis2-tracker/fixture-validation/.evidence/source-imports'), { recursive: true });
    await writeFile(join(root, 'dhis2-tracker/fixture-validation/.evidence/source-imports/state.json'), 'MUST NOT BE PACKAGED');
    await mkdir(join(root, 'opencrvs-event-search/fixture-validation/.generated/secrets'), { recursive: true });
    await writeFile(join(root, 'opencrvs-event-search/fixture-validation/.generated/secrets/client-secret'), 'MUST NOT BE PACKAGED');

    await packageSourceRecipes(root, join(root, 'first.tar.gz'));
    await packageSourceRecipes(root, join(root, 'second.tar.gz'));
    assert.deepEqual(await readFile(join(root, 'first.tar.gz')), await readFile(join(root, 'second.tar.gz')));
    const entries = [];
    await tar.list({ file: join(root, 'first.tar.gz'), onEntry: entry => { entries.push(entry.path); } });
    assert.deepEqual(entries, sourceRecipeFiles);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('downloaded recipes select rstack evidence only when the standalone tool is absent and unpinned', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'managed-recipes-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const recipes = join(dirname(new URL(import.meta.url).pathname), '../../../products/evidence/source-recipes');
  const file = join(root, 'recipes.tar.gz');
  await packageSourceRecipes(recipes, file);
  await tar.extract({ file, cwd: root });
  // Record the command selection here. The Evidence integration suite runs the real evaluator.
  await writeFile(join(root, 'rstack'), [
    '#!/usr/bin/env bash', 'set -euo pipefail',
    'printf "%s %s\\n" "$1" "$2" >> "$TMPDIR/calls"',
  ].join('\n') + '\n', { mode: 0o755 });
  const env = { TMPDIR: root, PATH: [root, execFileSync('getconf', ['PATH'], { encoding: 'utf8' }).trim()].join(delimiter) };
  const run = spawnSync('bash', ['run-fixtures.sh'], { cwd: root, env, encoding: 'utf8' });
  assert.equal(run.status, 0, run.stderr);
  const calls = await readFile(join(root, 'calls'), 'utf8');
  assert.deepEqual(calls.trim().split('\n'), Array.from({ length: 4 },
    () => ['evidence source', 'evidence check', 'evidence test']).flat());

  const pinned = spawnSync('bash', ['run-fixtures.sh'], {
    cwd: root, env: { ...env, EVIDENCECTL_BIN: join(root, 'missing-tool') }, encoding: 'utf8',
  });
  assert.notEqual(pinned.status, 0);
  assert.match(pinned.stderr, /EVIDENCECTL_BIN/u);
  assert.equal(await readFile(join(root, 'calls'), 'utf8'), calls);

  const prepare = (...args) => spawnSync('bash', ['run-fixtures.sh', '--prepare', ...args],
    { cwd: root, env, encoding: 'utf8' });
  const project = join(root, 'editable example');
  const ready = prepare('dhis2-tracker-linked', project);
  assert.equal(ready.status, 0, ready.stderr);
  const document = join(project, 'evidence.yaml');
  assert.match(await readFile(document, 'utf8'), /linked-active-status:/u);
  await writeFile(document, 'local edit');
  assert.notEqual(prepare('dhis2-tracker-linked', project).status, 0);
  assert.equal(await readFile(document, 'utf8'), 'local edit');
  assert.notEqual(prepare('../outside', join(root, 'unknown')).status, 0);
});

test('the source recipe inventory names every maintained recipe file', async () => {
  const site = join(dirname(new URL(import.meta.url).pathname), '..');
  const recipes = join(site, '../../products/evidence/source-recipes');
  const { readdir } = await import('node:fs/promises');
  const found = [];
  for (const entry of await readdir(recipes, { recursive: true, withFileTypes: true })) {
    if (!entry.isFile()) continue;
    const relative = join(entry.parentPath, entry.name).slice(recipes.length + 1);
    if (relative.includes('/.generated/') || relative.includes('/.evidence/') || relative.includes('/__pycache__/')) continue;
    found.push(relative);
  }
  assert.deepEqual(found.sort(), sourceRecipeFiles);
});

test('downloaded projects expose pack acquisition without retired source scripts', () => {
  const retiredExamples = [
    'standalone/functions/extract-licence.rhai',
    'standalone/functions/extract-parents.rhai',
    'standalone/functions/extract-person.rhai',
  ];
  const retiredRecipes = [
    'dhis2-tracker/adapters/dhis2-tracker-extract.rhai',
    'dhis2-tracker/adapters/dhis2-tracker-prepare.rhai',
    'dhis2-tracker/fixture-validation/functions/validation-seed-extract.rhai',
    'opencrvs-event-search/adapters/opencrvs-event-search-extract.rhai',
    'opencrvs-event-search/adapters/opencrvs-event-search-prepare.rhai',
    'opencrvs-event-search/fixture-validation/functions/validation-seed-extract.rhai',
  ];
  for (const file of retiredExamples) assert.ok(!exampleFiles.includes(file), file);
  for (const file of retiredRecipes) assert.ok(!sourceRecipeFiles.includes(file), file);
  assert.ok(exampleFiles.includes('standalone/adapter-packs/synthetic-register/scripts/lookup.rhai'));
  assert.ok(exampleFiles.includes('standalone/projections/person-facts.rhai'));
  assert.ok(exampleFiles.includes('standalone/schemas/person-facts.json'));
  assert.ok(exampleFiles.includes('linked-lookups/.gitignore'));
  for (const recipe of ['dhis2-tracker', 'opencrvs-event-search', 'dhis2-tracker-linked', 'opencrvs-event-repeat']) {
    assert.ok(sourceRecipeFiles.includes(`${recipe}/adapter-packs/${recipe}/scripts/source-recipe.rhai`));
    assert.ok(sourceRecipeFiles.includes(`${recipe}/fixture-validation/adapter-packs/validation-seed/scripts/lookup.rhai`));
  }
});

test('all four linked packs ship the same checked handoff helper', async () => {
  const root = join(dirname(new URL(import.meta.url).pathname), '../../../products/evidence');
  const packs = [
    ...['dhis2-tracker-linked', 'opencrvs-event-repeat'].map(id => `source-recipes/${id}/adapter-packs/${id}`),
    ...['households', 'districts'].map(id => `examples/linked-lookups/adapter-packs/${id}`),
  ];
  const helpers = await Promise.all(packs.map(pack => readFile(join(root, pack, 'scripts/follow.rhai'))));
  for (const helper of helpers.slice(1)) assert.deepEqual(helper, helpers[0]);
});

test('tutorial fact snapshots follow the standalone projection schema', async () => {
  const site = join(dirname(new URL(import.meta.url).pathname), '..');
  const standalone = join(site, '../../products/evidence/examples/standalone');
  const schema = JSON.parse(await readFile(join(standalone, 'schemas/person-facts.json'), 'utf8'));
  const facts = Object.entries(schema.properties)
    .sort(([left], [right]) => left.localeCompare(right, 'en'));
  const factTypes = facts.map(([name, shape]) => `${name} (${shape.type})`).join(', ');
  const factKeys = facts.map(([name]) => `\\"${name}\\"`).join(', ');
  const [firstAssertion, deployment] = await Promise.all([
    readFile(join(site, 'src/content/docs/tutorials/first-evidence-assertion.mdx'), 'utf8'),
    readFile(join(site, 'src/content/docs/tutorials/build-and-deploy-evidence-project.mdx'), 'utf8'),
  ]);

  assert.ok(deployment.includes(`      Facts: ${factTypes}`));
  assert.ok(firstAssertion.includes('birth date') && firstAssertion.includes('region'));
  assert.ok(deployment.includes(`"note": "fact keys [${factKeys}]"`));
});

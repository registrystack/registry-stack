// Unit tests for the parts of a long key reference (src/lib/reference-parts.mjs).

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { referenceParts, withPartList } from '../src/lib/reference-parts.mjs';

const row = (key, size = 100) => `| \`${key}\` | object | no | Not specified | None specified | ${'x'.repeat(size)} |`;
const section = (file, ...rows) => [
  `## \`${file}\``,
  '',
  'Generated from `schema.json` (beta).',
  '',
  '| Key path | Type | Required | Accepted values | Constraints | Description |',
  '| --- | --- | --- | --- | --- | --- |',
  ...rows,
].join('\n');
const page = {
  id: 'reference/keys',
  title: 'Key reference',
  body: [
    'Look up any key.',
    '## How to read the tables\n\n`fields[]` marks an array item.',
    section(
      'registry.yaml',
      row('actions'),
      row('actions.*'),
      row('actions.*.apiName'),
      row('actions.*.execution', 30_000),
      row('actions.*.execution.steps[].call', 15_000),
      row('actions.*.inputs[]', 30_000),
      row('kind'),
      row('recordTypes.*.fields', 20_000),
      row('version'),
    ),
    section('modules/<name>/module.yaml', row('kind'), row('version')),
    '## Notes\n\nSee [access](../../configure/access/).',
  ].join('\n\n'),
};
const parts = referenceParts(page);
const part = (id) => parts.find((candidate) => candidate.id === `reference/keys/${id}`);

test('a long file is cut at its keys, and a key that is too long one level deeper', () => {
  assert.deepEqual(parts.map(({ id }) => id), [
    'reference/keys/registry-yaml-actions-execution',
    'reference/keys/registry-yaml-actions',
    'reference/keys/registry-yaml',
    'reference/keys/module-yaml',
    'reference/keys/notes',
  ]);
  for (const { id, body } of parts) assert.ok(body.length < 60_000, `${id} has ${body.length} characters`);
});

test('every key is in exactly one part of its file, in the order of the page', () => {
  const keys = (text) => [...text.matchAll(/^\| `([^`]+)`/gm)].map(([, key]) => key);
  const cut = parts.flatMap(({ body }) => keys(body));
  assert.deepEqual([...cut].sort(), keys(page.body).sort());
  assert.deepEqual(keys(part('registry-yaml-actions').body), [
    'actions', 'actions.*', 'actions.*.apiName', 'actions.*.inputs[]',
  ]);
});

test('the title and description of a part name its keys', () => {
  assert.equal(part('registry-yaml').title, 'registry.yaml: other keys');
  assert.equal(part('registry-yaml-actions').title, 'registry.yaml: actions');
  assert.equal(
    part('registry-yaml-actions').description,
    'Keys of actions in registry.yaml: apiName, inputs. Other parts: execution.',
  );
  assert.equal(part('module-yaml').title, 'module.yaml: all keys');
  assert.equal(part('module-yaml').description, 'Keys of module.yaml: kind, version.');
});

test('the text of the page outside the long tables is a part too', () => {
  const { body } = part('notes');
  assert.match(body, /How to read the tables/);
  assert.match(body, /\[access\]\(\.\.\/\.\.\/configure\/access\/\)/);
  assert.doesNotMatch(body, /^\| `/m);
});

test('a part links to the page it is cut from', () => {
  assert.match(part('registry-yaml-actions').body, /^Part of the \[Key reference\]\(\.\.\/keys\.md\)\. .*\(\.\/notes\.md\)/);
});

test('the page starts with the list of its parts and keeps its text', () => {
  const text = withPartList(page.body, parts);
  assert.ok(text.endsWith(page.body));
  for (const { id, title } of parts) assert.ok(text.includes(`- [${title}](./${id.split('/').pop()}.md): `));
});

test('files that share a name or have a placeholder in it are named by their path', () => {
  const files = ['bundle/evidence.yaml', 'runtime.yaml', 'evidence.yaml', 'access/clients/<id>.yaml', 'source import resolution file'];
  const body = [...files.map((file) => section(file, row('kind'))), '## Next'].join('\n\n');
  const named = referenceParts({ id: 'reference/keys', title: 'Key reference', body });
  assert.deepEqual(named.map(({ id, title }) => [id, title]), [
    ['reference/keys/bundle-evidence-yaml', 'bundle/evidence.yaml: all keys'],
    ['reference/keys/runtime-yaml', 'runtime.yaml: all keys'],
    ['reference/keys/evidence-yaml', 'evidence.yaml: all keys'],
    ['reference/keys/access-clients-id-yaml', 'access/clients/<id>.yaml: all keys'],
    ['reference/keys/source-import-resolution-file', 'source import resolution file: all keys'],
    ['reference/keys/notes', 'Key reference: Notes'],
  ]);
});

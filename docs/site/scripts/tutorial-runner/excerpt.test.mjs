import assert from 'node:assert/strict';
import { copyFile, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';

import { checkExcerpt } from './excerpt.mjs';

const REPORT = `Locked the project modules. 1 artifact written.
  revision  sha256:aaa

0 errors, 2 findings.

{
  "changed": true,
  "modules": [
    {"digest": "sha256:bbb", "id": "record-notes", "status": "updated", "version": "0.2.0"}
  ]
}
`;

test('a text excerpt is a run of lines found at one indentation, with placeholders', () => {
  const file = 'entities:\n  - id: record\n    fields:\n      - {id: note, maxLength: 500}\n    modules:\n      - digest: "sha256:abc"\n';
  assert.equal(checkExcerpt('text', '- {id: note, maxLength: 500}', file), null);
  assert.equal(checkExcerpt('text', 'fields:\n  - {id: note, maxLength: 500}', file), null);
  assert.equal(checkExcerpt('text', 'modules:\n  - digest: "sha256:<digest>"', file), null);
});

test('a text excerpt whose lines are not together, or not at one indentation, is not found', () => {
  const file = 'a: 1\nb: 2\nc: 3\n  d: 4\n';
  assert.match(checkExcerpt('text', 'a: 1\nc: 3', file), /no run of lines matches/u);
  assert.match(checkExcerpt('text', 'c: 3\nd: 4', file), /no run of lines matches/u);
  assert.match(checkExcerpt('text', 'maxLength: 1000', file), /excerpt:\n {2}maxLength: 1000/u);
});

test('a YAML excerpt matches the same typed values with readable block collections', () => {
  const source = `actions:
  update-contact:
    display: {label: Update contact, description: Replace one address.}
    inputs:
      - {id: contact, type: reference, required: true}
    plan:
      target: {fromInput: contact}
`;
  const excerpt = `update-contact:
  display:
    label: Update contact
    description: Replace one address.
  inputs:
    - id: contact
      type: reference
      required: true
  plan:
    target:
      fromInput: contact`;
  assert.equal(checkExcerpt('yaml', excerpt, source), null);
});

test('a YAML excerpt remains a subset and reports a typed mismatch', () => {
  const source = 'recordTypes:\n  contact:\n    display: {label: Contact, hidden: false}\n';
  assert.equal(checkExcerpt('yaml', 'label: Contact', source), null);
  assert.match(
    checkExcerpt('yaml', 'hidden: true', source),
    /closest: at \$\.hidden: expected true, got false/u,
  );
});

test('an intentional YAML fragment falls back to literal line matching when it cannot parse', () => {
  const source = 'before: true\nfragment: [\nafter: true\n';
  assert.equal(checkExcerpt('yaml', 'fragment: [', source), null);
  assert.match(checkExcerpt('yaml', 'missing: [', source), /no run of lines matches/u);
});

test('a literal YAML fragment may show one item of a longer sequence', () => {
  const source = 'routes:\n  - id: read\n    method: GET\n  - id: write\n    method: POST\n';
  assert.equal(checkExcerpt('yaml', '- id: read\n  method: GET', source), null);
});

test('a literal YAML excerpt needs no installed YAML package', async () => {
  const scratch = await mkdtemp(join(tmpdir(), 'tutorial-excerpt-'));
  try {
    await Promise.all([
      copyFile(new URL('./excerpt.mjs', import.meta.url), join(scratch, 'excerpt.mjs')),
      copyFile(new URL('./expect.mjs', import.meta.url), join(scratch, 'expect.mjs')),
    ]);
    const isolated = await import(pathToFileURL(join(scratch, 'excerpt.mjs')).href);
    assert.equal(isolated.checkExcerpt('yaml', 'name: reader', 'name: reader\n'), null);
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
});

test('a YAML excerpt preserves full integer precision', () => {
  assert.match(
    checkExcerpt('yaml', 'maximum: 9223372036854775807', 'maximum: 9223372036854775806\n'),
    /expected 9223372036854775807, got 9223372036854775806/u,
  );
});

test('a JSON excerpt is an object whose keys and values some object in the source carries', () => {
  const excerpt = '{"digest": "sha256:<digest>", "id": "record-notes", "status": "updated", "version": "0.2.0"}';
  assert.equal(checkExcerpt('json', excerpt, REPORT), null);
  assert.equal(checkExcerpt('json', '{"changed": true}', REPORT), null);
  const schema = '{"properties": {"internalNote": {"anyOf": [{"type": "string"}, {"type": "null"}]}, "code": {"type": "string"}}}';
  assert.equal(checkExcerpt('json', '{"internalNote": {"anyOf": [{"type": "string"}, {"type": "null"}]}}', schema), null);
});

test('a JSON excerpt names the closest object when no object matches', () => {
  const problem = checkExcerpt('json', '{"id": "record-notes", "version": "0.3.0"}', REPORT);
  assert.match(problem, /no object in it carries every key of the excerpt with the same value/u);
  assert.match(problem, /closest: at \$\.version: expected "0\.3\.0", got "0\.2\.0"/u);
  assert.match(checkExcerpt('json', '{"missing": 1}', REPORT), /no object in it has the keys "missing"/u);
});

test('a JSON excerpt against output with no JSON in it says so', () => {
  assert.match(checkExcerpt('json', '{"a": 1}', 'plain text only\n'), /holds no JSON document/u);
  assert.match(checkExcerpt('json', '{"a": ', '{}'), /the page's own block is not JSON/u);
});

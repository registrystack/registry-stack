import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

import { ARCHIVED_EVIDENCE_PATHS } from '../src/lib/archived-evidence-paths.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const checker = resolve(here, 'check-built-links.mjs');

function write(root, path, content) {
  const target = resolve(root, path);
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, content);
}

function fixture(t, archivedHref) {
  const root = mkdtempSync(resolve(tmpdir(), 'registry-built-links-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  write(root, 'dist/index.html', '<html></html>');
  write(root, 'dist/explanation/current/index.html', '<html id="current"></html>');
  write(
    root,
    'dist/v/v1/reference/standards/index.html',
    `<html><a href="${archivedHref}">Evidence</a></html>`,
  );
  write(root, 'dist/v/v2/explanation/current/index.html', '<html id="archived"></html>');
  write(root, 'src/data/contracts.yaml', '[]\n');
  write(
    root,
    'src/data/docsets.yaml',
    `current: latest
released: v1
docsets:
  - id: latest
    label: Latest
    path: /dev/
    status: current
    availability: unreleased
    source: main
    published_at: 2026-07-26
    description: Current docs.
    products: {}
  - id: v1
    label: Version 1
    path: /v/v1/
    status: archived
    availability: released
    source: v1
    published_at: 2026-07-25
    description: Archived docs.
    products: {}
  - id: v2
    label: Version 2
    path: /v/v2/
    status: archived
    availability: released
    source: v2
    published_at: 2026-07-24
    description: Another archived docset.
    products: {}
`,
  );
  write(
    root,
    'src/data/standards.yaml',
    `- id: test
  official_url: /not-evidence/
  evidence_docs:
    - label: current
      url: /explanation/current/
`,
  );
  return root;
}

function run(root, args = []) {
  return spawnSync(process.execPath, [checker, ...args], { cwd: root, encoding: 'utf8' });
}

test('allows an archived standards page to cite root-relative current evidence', (t) => {
  const result = run(fixture(t, '/explanation/current/'));
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /Built link check passed/);
});

test('allows an archived page to cite evidence the current data no longer names', (t) => {
  for (const path of ARCHIVED_EVIDENCE_PATHS) {
    const root = fixture(t, path);
    write(root, `dist${path}index.html`, '<html></html>');
    const result = run(root);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /Built link check passed/);
  }
});

test('rejects archived evidence that no longer resolves on the current site', (t) => {
  for (const path of ARCHIVED_EVIDENCE_PATHS) {
    const result = run(fixture(t, path));
    assert.equal(result.status, 1);
    assert.match(result.stderr, /links to missing/);
  }
});

test('allows archived navigation to the production development mount', (t) => {
  const result = run(fixture(t, '/dev/explanation/current/'));
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /Built link check passed/);
});

test('allows archived navigation through the legacy preview redirect', (t) => {
  const root = fixture(t, '/preview/');
  const result = run(root);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /Built link check passed/);
});

test('does not fall back when the legacy preview mount exists', (t) => {
  const root = fixture(t, '/preview/explanation/current/');
  write(root, 'dist/preview/index.html', '<html></html>');
  const result = run(root);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /links to missing/);
});

test('does not fall back when the production current-docset mount exists', (t) => {
  const root = fixture(t, '/dev/explanation/current/');
  write(root, 'dist/dev/index.html', '<html></html>');
  const result = run(root);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /links to missing/);
});

test('allows archived navigation to another declared archive', (t) => {
  const result = run(fixture(t, '/v/v2/explanation/current/'));
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /Built link check passed/);
});

test('keeps rejecting unrelated links that escape an archive', (t) => {
  const result = run(fixture(t, '/not-evidence/'));
  assert.equal(result.status, 1);
  assert.match(result.stderr, /links outside its archive/);
});

test('rejects paths that only share the production mount prefix', (t) => {
  const result = run(fixture(t, '/dev-escape/explanation/current/'));
  assert.equal(result.status, 1);
  assert.match(result.stderr, /links outside its archive/);
});

test('current scope accepts a declared archive without requiring its target tree', (t) => {
  const root = fixture(t, '/explanation/current/');
  write(root, 'dist/index.html', '<html><a href="/v/v1/missing/">Release</a></html>');
  const current = run(root, ['--scope', 'current']);
  const all = run(root);
  assert.equal(current.status, 0, current.stderr);
  assert.equal(all.status, 1);
  assert.match(all.stderr, /links to missing/);
});

test('current scope rejects links to undeclared archives', (t) => {
  const root = fixture(t, '/explanation/current/');
  write(root, 'dist/index.html', '<html><a href="/v/missing/">Release</a></html>');
  const current = run(root, ['--scope', 'current']);
  assert.equal(current.status, 1);
  assert.match(current.stderr, /links to unknown archive/);
});

test('allows frozen links to archives outside the publication window', (t) => {
  const root = fixture(t, '/explanation/current/');
  const manifestPath = resolve(root, 'src/data/docsets.yaml');
  const manifest = readFileSync(manifestPath, 'utf8')
    .replace('current: latest\n', 'current: latest\npublished_archive_limit: 1\n')
    .replace('released: v1\n', 'released: v2.0.0\n')
    .replaceAll('id: v1\n', 'id: v1.0.0\n')
    .replaceAll('path: /v/v1/\n', 'path: /v/1.0.0/\n')
    .replaceAll('id: v2\n', 'id: v2.0.0\n')
    .replaceAll('path: /v/v2/\n', 'path: /v/2.0.0/\n');
  writeFileSync(manifestPath, manifest);
  write(root, 'dist/dev/index.html', '<html></html>');
  write(root, 'dist/index.html', '<html><a href="/v/1.0.0/removed/">Old docs</a></html>');

  const result = run(root);
  assert.equal(result.status, 0, result.stderr);
});

test('allows retained archive links to retired archives without a production mount', (t) => {
  const root = fixture(t, '/explanation/current/');
  const manifestPath = resolve(root, 'src/data/docsets.yaml');
  const manifest = readFileSync(manifestPath, 'utf8')
    .replace('current: latest\n', 'current: latest\npublished_archive_limit: 1\n')
    .replace('released: v1\n', 'released: v2.0.0\n')
    .replaceAll('id: v1\n', 'id: v1.0.0\n')
    .replaceAll('path: /v/v1/\n', 'path: /v/1.0.0/\n')
    .replaceAll('id: v2\n', 'id: v2.0.0\n')
    .replaceAll('path: /v/v2/\n', 'path: /v/2.0.0/\n');
  writeFileSync(manifestPath, manifest);
  write(
    root,
    'dist/v/2.0.0/index.html',
    '<html><a href="/v/1.0.0/removed/">Old docs</a></html>',
  );

  const result = run(root);
  assert.equal(result.status, 0, result.stderr);
});

test('rejects mutable development links to retired archives', (t) => {
  const root = fixture(t, '/explanation/current/');
  const manifestPath = resolve(root, 'src/data/docsets.yaml');
  const manifest = readFileSync(manifestPath, 'utf8')
    .replace('current: latest\n', 'current: latest\npublished_archive_limit: 1\n')
    .replace('released: v1\n', 'released: v2.0.0\n')
    .replaceAll('id: v1\n', 'id: v1.0.0\n')
    .replaceAll('path: /v/v1/\n', 'path: /v/1.0.0/\n')
    .replaceAll('id: v2\n', 'id: v2.0.0\n')
    .replaceAll('path: /v/v2/\n', 'path: /v/2.0.0/\n');
  writeFileSync(manifestPath, manifest);
  write(root, 'dist/dev/index.html', '<html><a href="/v/1.0.0/removed/">Old docs</a></html>');

  const result = run(root);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /links to missing/);
});

test('checks a tree larger than the heap, one page at a time', (t) => {
  const root = fixture(t, '/explanation/current/');
  const padding = '<p>registry</p>'.repeat(70_000);
  const pages = 300;
  for (let page = 0; page < pages; page += 1) {
    write(
      root,
      `dist/large/${page}/index.html`,
      `<html><h2 id="a-heading-long-enough-to-be-a-slice-${page}">Heading</h2>${padding}</html>`,
    );
  }
  write(
    root,
    'dist/index.html',
    `<html><a href="/large/${pages - 1}/#a-heading-long-enough-to-be-a-slice-${pages - 1}">Last</a></html>`,
  );
  const result = spawnSync(
    process.execPath,
    ['--max-old-space-size=96', checker, '--scope', 'current'],
    { cwd: root, encoding: 'utf8' },
  );
  assert.equal(result.status, 0, result.stderr.slice(-400));
  assert.match(result.stdout, /Built link check passed/);
});

test('reports every broken link in a tree larger than the heap', (t) => {
  const root = fixture(t, '/explanation/current/');
  const padding = '<p>registry</p>'.repeat(70_000);
  const pages = 300;
  for (let page = 0; page < pages; page += 1) {
    write(
      root,
      `dist/large/${page}/index.html`,
      `<html><a href="/a-missing-page-with-a-long-path/">Gone</a>${padding}</html>`,
    );
  }
  const result = spawnSync(
    process.execPath,
    ['--max-old-space-size=96', checker, '--scope', 'current'],
    { cwd: root, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 },
  );
  assert.equal(result.status, 1, result.stderr.slice(-400));
  assert.equal(result.stderr.match(/links to missing/g)?.length, pages);
});

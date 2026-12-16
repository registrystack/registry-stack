import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';
import { test } from 'node:test';

const checker = resolve(import.meta.dirname, 'check-doc-frontmatter.mjs');

function checkTutorial(t, persona) {
  const root = mkdtempSync(resolve(tmpdir(), 'doc-personas-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(resolve(root, 'src/data'), { recursive: true });
  mkdirSync(resolve(root, 'src/content/docs'), { recursive: true });
  writeFileSync(resolve(root, 'src/data/standards.yaml'), '- id: openapi\n');
  const metadata = {
    title: 'Check an applicant’s age',
    description: 'Get a signed answer without collecting a date of birth.',
    doc_type: 'tutorial',
    owner: 'registry-docs',
    source_repos: ['registry-stack'],
    locale: 'en',
    status: 'current',
    last_reviewed: 'unreviewed',
    standards_referenced: [],
    persona,
  };
  writeFileSync(resolve(root, 'src/content/docs/age.mdx'), `---\n${JSON.stringify(metadata)}\n---\n`);
  return spawnSync(process.execPath, [checker], { cwd: root, encoding: 'utf8' });
}

test('a tutorial can introduce its task without requiring a deployment role', (t) => {
  const result = checkTutorial(t);
  assert.equal(result.status, 0, result.stderr);
});

test('existing deployment roles still validate', (t) => {
  const result = checkTutorial(t, ['assertion provider', 'consumer or verifier']);
  assert.equal(result.status, 0, result.stderr);
});

test('a specification audience is not a valid deployment role', (t) => {
  const result = checkTutorial(t, ['integrator']);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /invalid persona "integrator"/);
});

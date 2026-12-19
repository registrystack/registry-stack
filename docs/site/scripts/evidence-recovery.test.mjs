import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { parse } from 'yaml';

const read = (path) => readFileSync(new URL(path, import.meta.url), 'utf8');
const guide = (slug) => read(`../src/content/docs/operate/${slug}.mdx`).replace(/\{\/\*[\s\S]*?\*\/\}/g, '');

test('incident response directs operators to the compromised signing key procedure', () => {
  const checklist = read('../src/content/docs/security/hardening-checklist.mdx');
  assert.doesNotMatch(checklist, /signing\.revokedKeyIds/);
  assert.ok(checklist.includes('rotate-evidence-signing-keys/#revoke-a-compromised-version'));
});

test('the backup list covers the required credential status store and key rings', () => {
  const runtime = parse(read('../../../products/evidence/contracts/runtime.schema.yaml'));
  const backup = guide('advanced/back-up-and-restore').split('### Evidence state')[1]?.split('\n### ')[0];
  assert.ok(backup, 'missing Evidence backup list');
  for (const field of runtime.properties.credentialStatus.required) {
    assert.ok(
      [field, `credentialStatus.${field}`].some((key) => backup.includes(`\`${key}\``)),
      `missing credentialStatus.${field} in the backup list`,
    );
  }
});

test('the restore instructions link to the credential status verification procedure', () => {
  const restore = guide('advanced/back-up-and-restore').split('## Restore Evidence')[1]?.split('\n## ')[0];
  assert.ok(restore?.includes('verify-an-evidence-answer/#check-a-credentials-status'));
});

test('the one-off reconciliation example requires a reviewed count, never a preset allowance', () => {
  const example = guide('evidence-credential-status').split('```sh').slice(1)
    .map((block) => block.split('```')[0])
    .find((block) => block.includes('--accept-guard'));
  assert.ok(example, 'missing guard override example');
  assert.ok(example.includes('<approved-count>'), 'make the approved count a required input');
  assert.doesNotMatch(example, /--accept-guard["',=\s]+\d/);
});

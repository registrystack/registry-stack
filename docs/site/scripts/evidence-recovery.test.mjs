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

test('the drill changes status on the source before restoration and verifies the restored lists', () => {
  const drill = guide('advanced/back-up-and-restore').split('\n## ')
    .find((section) => section.includes('](#restore-evidence)'));
  assert.ok(drill);
  const setup = drill.split(/^1\. /mu)[0];
  const backup = setup.indexOf('](#evidence-state)');
  const change = 'evidence-credential-status/#change-a-status-as-an-operator)';
  assert.ok(backup >= 0 && setup.indexOf(change) > backup, 'back up before changing status');
  const after = drill.split('](#restore-evidence)')[1];
  assert.ok(after.includes('verify-an-evidence-answer/#check-a-credentials-status)'));
  assert.ok(!after.includes(change), 'never repeat a withdrawal on the restored system');
});

test('rollback checks list continuity and source mappings before directing an operator to the backup', () => {
  const page = guide('advanced/upgrade-and-retire');
  const rollback = page.split('\n## ').find((section) => section.includes('back-up-and-restore/#restore-evidence)'));
  assert.ok(rollback);
  const restore = rollback.indexOf('](../back-up-and-restore/)');
  assert.ok(restore >= 0);
  const before = rollback.slice(0, restore);
  assert.ok(before.includes('](#retire-evidence)'));
  assert.ok(before.includes('evidence-configuration/#credential-status)'));
  assert.ok(before.includes('`mappingVersion`'));
  assert.ok(before.includes('`mapping-superseded`'));
});

test('the one-off reconciliation example requires a reviewed count, never a preset allowance', () => {
  const example = guide('evidence-credential-status').split('```sh').slice(1)
    .map((block) => block.split('```')[0])
    .find((block) => block.includes('--accept-guard'));
  assert.ok(example, 'missing guard override example');
  const input = example.match(/--arg\s+(\w+)\s+['"]?<[^>\n]+>['"]?\s/u);
  assert.ok(input, 'the operator must supply the count');
  const guard = example.match(/"--accept-guard"\s*,\s*\$(\w+)\s*\]/u);
  assert.equal(guard?.[1], input[1], 'pass the reviewed count to the guard unchanged');
});

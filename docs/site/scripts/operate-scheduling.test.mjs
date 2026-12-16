import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const page = readFileSync(new URL('../src/content/docs/operate/scheduling.mdx', import.meta.url), 'utf8');
const install = page.match(/^## Install the runtime\n([\s\S]*?)(?=^## )/mu)?.[1];
assert.ok(install, 'the operator guide has an installation section');

test('Scheduling operators install and check both binaries from the selected numbered release', () => {
  assert.match(install, /^tag='<tag>'$/mu);
  assert.match(install, /\/releases\/download\/\$\{tag\}\/scheduling-install\.sh/u);
  assert.doesNotMatch(install, /\/releases\/latest\/download\//u);
  assert.match(install, /^scheduling --version$/mu);
  assert.match(install, /^schedulingctl --version$/mu);
});

test('Scheduling operator guidance distinguishes the published platforms and release source', () => {
  const policy = readFileSync(new URL('../../../release/glibc-floor.env', import.meta.url), 'utf8');
  const floor = policy.match(/^REGISTRY_GLIBC_FLOOR=(\d+\.\d+)$/mu)?.[1];
  assert.ok(floor, 'the release policy defines a GNU libc floor');
  assert.match(install, /Linux amd64, Linux arm64,\s+and macOS arm64/u);
  assert.ok(install.includes(`GNU libc ${floor} or later`));
  assert.match(install, /curl 7\.76 or later/u);
  assert.match(install, /https:\/\/github\.com\/registrystack\/registry-stack\/blob\/[^)]+\/release\/VERIFY\.md/u);
  assert.match(install, /SCHEDULING_ASSET_DIR="\$PWD"/u);
  assert.match(install, /`source_sha` in the release manifest/u);
});

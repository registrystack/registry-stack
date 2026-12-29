import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { basename } from 'node:path';
import { test } from 'node:test';

const read = (path) => readFileSync(new URL(path, import.meta.url), 'utf8');
const reference = (page) => read(`../src/content/docs/reference/${page}.mdx`).replace(/\{\/\*[\s\S]*?\*\/\}/g, '');

test('TypeScript examples import the generated service and public package entry points', () => {
  const page = reference('typescript-clients');
  const client = JSON.parse(read('../../../clients/typescript/package.json'));
  const output = page.match(/--output (\S+\.ts)/)[1];
  const service = './' + basename(output);
  const imports = Array.from(page.matchAll(/^import .* from ['"]([^'"]+)['"]/gm), (match) => match[1]);
  assert.ok(imports.includes(service), `missing import from ${service}`);
  for (const path of imports) {
    if (path === service) continue;
    assert.ok(path === client.name || path.startsWith(client.name + '/'), path);
    assert.ok(client.exports['.' + path.slice(client.name.length)], path);
  }
});

test('reader can find the receipt lookups and statistics reads by binding method name', () => {
  const inventory = JSON.parse(read('../../../products/breg/contracts/client-capabilities.json'));
  const methods = inventory.capabilities.flatMap(({ rust, node, python }) => [...rust, ...node, ...python]);
  for (const [product, operations] of Object.entries({
    notifications: ['message_receipt'],
    booking: ['appointment_receipt'],
    breg: ['statistics_read', 'statistics_batch_read'],
  })) {
    const page = reference(product === 'breg' ? 'breg-client-capabilities' : 'client-api');
    const binding = read(`../../../crates/registry-stack-client-node/${product}/client.d.ts`);
    for (const operation of operations) {
      const node = operation.replace(/_(.)/g, (_, letter) => letter.toUpperCase());
      assert.ok(binding.includes(node + '('), node);
      for (const name of [operation, node]) {
        assert.ok(page.includes(name) || (product === 'breg' && methods.includes(name)), name);
      }
    }
  }
});

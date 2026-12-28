import assert from 'node:assert/strict';
import { access, readFile } from 'node:fs/promises';
import { productRoutes } from '../src/lib/docset-products.mjs';
import { coordinatorRetirementRedirects } from '../src/lib/coordinator-retirement-redirects.mjs';
import test from 'node:test';

const page = new URL('../src/content/docs/start/flow.mdx', import.meta.url);
const permit = new URL('../../../products/flow/examples/permit/', import.meta.url);

test('the repository points new service authors to a runnable Flow example', async () => {
  const root = new URL('../../../', import.meta.url);
  const readme = await readFile(new URL('README.md', root), 'utf8');
  assert.ok(!readme.includes('/dev/start/coordinator/'), 'retired Coordinator overview');
  assert.ok(readme.includes('(products/flow/owner-exports.md)'));
  await access(new URL('products/flow/owner-exports.md', root));
});

test('links from retired procedures lead to the transition guidance', async () => {
  const guide = await readFile(page, 'utf8');
  const links = coordinatorRetirementRedirects({ products: { 'registry-flow': {} } }, (route) => route);
  for (const route of productRoutes('registry-coordinator')) {
    const slug = route.slice(1, -1);
    await assert.rejects(access(new URL('../src/content/docs/' + slug + '.mdx', import.meta.url)), { code: 'ENOENT' });
    for (const address of [route, '/' + slug + '.md']) {
      assert.equal(links[address], '/start/flow/#moving-from-coordinator');
    }
  }
  assert.match(guide, /^## Moving from Coordinator$/m);
  assert.match(guide, /open runs/);
});

test('operators can find the matching release and verify a replacement before cutover', async () => {
  const guide = (await readFile(page, 'utf8')).split('## Moving from Coordinator')[1];
  assert.match(guide, /source preview/);
  assert.match(guide, /version picker/);
  assert.match(guide, /test a separate Flow project[\s\S]+stop new submissions/i);
  for (const reason of ['delivery-unknown', 'delivered-access-inactive']) assert.ok(guide.includes(reason));
  const redirects = coordinatorRetirementRedirects({ products: { 'registry-flow': {} } }, (url) => '/dev' + url);
  for (const url of ['/reference/apis/registry-coordinator/', '/reference/apis/coordinator/operations/startrun/',
    '/reference/cli/coordinatorctl/status/', '/operate/coordinator.md']) {
    assert.equal(redirects[url], '/dev/start/flow/#moving-from-coordinator');
  }
});

test('the repair restores the unique approval mapping in the permit starter', async () => {
  const guide = await readFile(page, 'utf8');
  const source = await readFile(new URL('processes/issue.bpmn', permit), 'utf8');
  const edits = [...guide.matchAll(/^```xml\n(.+)\n```$/gm)].map(([, line]) => line.trim());
  const [broken, repair] = edits;
  assert.equal(edits.length, 2);
  assert.equal(source.split(repair).length, 2);
  assert.equal(source.includes(broken), false);
  assert.equal(broken, repair.replace('review.receipt', 'read.application'));
  assert.equal(source.replace(repair, broken).replace(broken, repair), source);
});

test('the permit outcomes match the examples readers run', async () => {
  const guide = await readFile(page, 'utf8');
  for (const name of ['approved', 'refused', 'missing', 'unlisted']) {
    const file = name + '.json';
    const example = JSON.parse(await readFile(new URL('examples/' + file, permit), 'utf8'));
    assert.ok(guide.includes('| `' + file + '` | `' + example.expect.end + '` |'), file);
  }
});

test('the second service reuses the same approval mapping and checks both decisions', async () => {
  const guide = await readFile(page, 'utf8');
  const renewal = new URL('../renewal/', permit);
  const process = await readFile(new URL('processes/service.bpmn', renewal), 'utf8');
  const approval = process.match(/<flow:input name="approval" [^>]+\/>/)[0];
  assert.ok(guide.includes(approval));
  assert.ok(guide.includes('flow test products/flow/examples/renewal'));
  for (const file of ['success.json', 'declined.json']) {
    const example = JSON.parse(await readFile(new URL('examples/' + file, renewal), 'utf8'));
    assert.ok(guide.split('\n').some((line) => line.includes(file) && line.includes(example.expect.end)), file);
  }
});

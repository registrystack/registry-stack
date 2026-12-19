import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { parse } from 'yaml';

const read = (path) => readFile(new URL(path, import.meta.url), 'utf8');
const page = (slug) => read(`../src/content/docs/${slug}.mdx`);

const versionFloor = (text) => text.match(/(?<![\d.])(\d+)\.(\d+)(?:\.\d+)? or later/u)?.slice(1).map(Number);

test('minimum versions retain their major and minor when a patch is given', () => {
  assert.deepEqual(versionFloor('0.59.0 or later'), [0, 59]);
});

test('positional project commands require the release that introduced them', async () => {
  const release = parse(await read('../../../release/manifests/registry-stack-beta-74.yaml'));
  const change = release.warnings.find(({ code }) => code === 'cli-positional-project');
  const [major, minor] = release.stack.version.split('.').map(Number);
  for (const [product, slug] of [
    ['discovery', 'tutorials/publish-and-consume-discovery-index'],
    ['documents', 'tutorials/first-documents'],
    ['messaging', 'configure/messaging'],
    ['adapter', 'configure/adapter'],
  ]) {
    assert.ok(change.products.includes(product));
    const source = await page(slug);
    const check = source.search(new RegExp(`^(?:rstack ${product}|${product}ctl) check [^-\\s]`, 'mu'));
    assert.ok(check >= 0, slug);
    const floor = versionFloor(source.slice(0, check));
    assert.ok(floor, slug);
    const [claimedMajor, claimedMinor] = floor;
    assert.ok(claimedMajor > major || (claimedMajor === major && claimedMinor >= minor), slug);
  }
});

test('the first Adapter exercise checks the starter and then replays its recorded exchanges', async () => {
  const source = await page('configure/adapter');
  const commands = [...source.matchAll(/^rstack adapter (init|check|fixtures replay) (\S+)$/gmu)];
  const project = commands[0]?.[2];
  assert.ok(project);
  assert.deepEqual(commands.slice(0, 3).map(([, action, path]) => [action, path]), [
    ['init', project],
    ['check', project],
    ['fixtures replay', project],
  ]);
  const fixture = parse(await read('../../../products/adapter/examples/facade-recovery/fixture.yaml'));
  for (const { request } of fixture.entries[0].upstream) {
    assert.ok(source.includes(`${request.method} ${request.path}`));
  }
});

test('claim and decision each have a repeatable request with a saved key and revision', async () => {
  const source = await page('tutorials/review-an-application-and-send-a-notice');
  const blocks = [...source.matchAll(/^```sh\n([\s\S]*?)\n```$/gmu)].map(([, body]) => body);
  const keys = new Set();
  for (const operation of ['claim', 'decisions']) {
    const index = blocks.findIndex((body) => body.includes(`/$task_id/${operation}?`));
    assert.ok(index > 0, operation);
    const request = blocks[index];
    const key = request.match(/--idempotency-key "\$(\w+)"/u)?.[1];
    const revision = request.match(/--if-match .*?\$(\w+)/u)?.[1];
    assert.ok(key && revision, operation);
    keys.add(key);
    const preparation = blocks[index - 1];
    assert.ok(preparation.includes(`${key}="$(openssl rand -hex 16)"`));
    const saved = preparation.split('\n').find((line) => line.startsWith(`${revision}="$(jq`));
    const taskFile = operation === 'claim' ? 'tasks.json' : 'task.json';
    assert.ok(saved?.includes('.revision') && saved.includes(`tutorial-work/${taskFile}`), operation);
    assert.doesNotMatch(request, /openssl rand|jq |cat >|^\w+=/mu);
    if (operation === 'decisions') assert.match(request, /--input tutorial-work\/decision\.json/u);
  }
  assert.equal(keys.size, 2);
});

test('the SQLite starter passes unchanged before the grant and fixture are adapted', async () => {
  const tutorial = await page('tutorials/connect-a-sqlite-extract');
  const proof = tutorial.indexOf('rstack evidence test . --target local-target.yaml --deny-warnings');
  assert.ok(proof > 0);
  const adaptation = tutorial.slice(proof).split('\n## ')[1];
  assert.ok(adaptation);
  for (const field of ['urn:example:', 'purpose', 'dev-authority.yaml', 'privacyExpectation.evidenceContains']) {
    assert.ok(adaptation.includes(`\`${field}\``), field);
  }
});

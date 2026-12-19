import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { parse } from 'yaml';
import { readJourney } from './tutorial-runner/page.mjs';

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
  const blocks = readJourney(source).steps.filter((step) => step.kind === 'run').map((step) => step.code);
  let start = 0;
  const keys = new Set();
  for (const operation of ['claim', 'decisions']) {
    const index = blocks.findIndex((body) => body.includes(`/$task_id/${operation}?`));
    assert.ok(index > 0, operation);
    const request = blocks[index];
    const key = request.match(/--idempotency-key "\$(\w+)"/u)?.[1];
    const revision = request.match(/--if-match .*?\$(\w+)/u)?.[1];
    assert.ok(key && revision, operation);
    keys.add(key);
    const preparation = blocks.slice(start, index).join('\n').split('\n');
    start = index + 1;
    const assignment = (name) => preparation.findLast((line) => line.startsWith(name + '='));
    assert.match(assignment(key), /="?\$\(openssl\s+rand\s+-hex\s+[1-9]\d*\)"?$/u);
    const saved = assignment(revision);
    const taskFile = operation === 'claim' ? 'tasks.json' : 'task.json';
    assert.ok(saved?.includes('$(jq') && saved.includes('.revision') && saved.includes(`tutorial-work/${taskFile}`), operation);
    assert.doesNotMatch(request, /openssl rand|jq |cat >|^\w+=/mu);
    if (operation === 'decisions') assert.match(request, /--input tutorial-work\/decision\.json/u);
  }
  assert.equal(keys.size, 2);
});

test('the SQLite starter passes unchanged before the grant and fixture are adapted', async () => {
  const tutorial = await page('tutorials/connect-a-sqlite-extract');
  const { steps } = readJourney(tutorial);
  const proof = steps.find((step) => step.kind === 'expect' && step.text.includes('fixtures/record-status.yaml'));
  assert.ok(proof);
  const command = steps[proof.runIndex].code.replaceAll(/\\\n\s*/gu, ' ');
  assert.match(command, /^rstack evidence test \.\s/u);
  assert.match(command, /--target local-target\.yaml\b/u);
  assert.match(command, /--deny-warnings\b/u);
  const before = tutorial.split('\n').slice(0, proof.line).join('\n');
  assert.ok(!before.includes('`urn:example:`') || !before.includes('`purpose`'));
  const edits = tutorial.slice(before.length).split(/^## /mu).find((part) => part.includes('`privacyExpectation.evidenceContains`'));
  assert.ok(edits);
  for (const field of ['urn:example:', 'purpose', 'dev-authority.yaml']) {
    assert.ok(edits.includes(`\`${field}\``), field);
  }
});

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
    ['notifications', 'configure/notifications'],
    ['adapter', 'configure/adapter'],
  ]) {
    // The positional syntax first shipped under the original release name.
    assert.ok(change.products.includes(product === 'notifications' ? 'messaging' : product));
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

test('the Casework tutorial pairs each repeatable request with its own key and saved revision', async () => {
  const { steps } = readJourney(await page('tutorials/first-casework'));
  let start = 0;
  const keys = new Set();
  for (const [operation, taskFile] of [['claim', 'tasks.json'], ['decisions', 'claimed.json']]) {
    const index = steps.findIndex((step) =>
      step.kind === 'run' && step.code.includes(`/$task_id/${operation}"`));
    assert.ok(index > start, operation);
    const request = steps[index].code;
    const key = request.match(/--header 'Idempotency-Key: ([\w-]+)'/u)?.[1];
    const revision = request.match(/--header "If-Match: \\"\$(\w+)\\""/u)?.[1];
    assert.ok(key && revision, operation);
    keys.add(key);
    const preparation = steps.slice(start, index);
    const lines = preparation.filter((step) => step.kind === 'run').flatMap((step) => step.code.split('\n'));
    const saved = lines.findLastIndex((line) => line.startsWith(revision + '='));
    assert.ok(saved > 0 && lines[saved].includes('$(jq') && lines[saved].includes('.revision') &&
      lines[saved].includes(taskFile), operation);
    assert.ok(lines.slice(0, saved).some((line) => line.includes(`--output ${taskFile}`)), operation);
    assert.ok(!request.split('\n').some((line) => line.startsWith(revision + '=')), operation);
    if (operation === 'decisions') {
      assert.ok(preparation.some((step) => step.kind === 'file' && step.path === 'decision.json'));
      assert.match(request, /--data @decision\.json/u);
    }
    // The claim block saves its returned revision for the decision.
    start = index;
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

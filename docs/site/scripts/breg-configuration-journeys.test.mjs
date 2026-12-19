import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { parse } from 'yaml';
import { extractLinks, headingSlugs } from './check-draft-links.mjs';

function read(path) {
  return readFileSync(new URL(path, import.meta.url), 'utf8');
}

function guide(name) {
  return read(`../src/content/docs/configure/${name}.mdx`);
}

function yamlExample(page, key) {
  const blocks = page.matchAll(/^```yaml.*\n([\s\S]*?)^```$/gmu);
  const example = [...blocks].find(([, code]) => code.startsWith(key + ':'));
  assert.ok(example, key);
  return parse(example[1]);
}

// Locate an instruction by the data or command it explains. Heading labels can change.
function section(page, marker) {
  const part = page.split(/(?=^#{2,3} )/mu).find((text) => marker.test(text));
  assert.ok(part, String(marker));
  return part;
}

function anchor(part) {
  return '#' + headingSlugs(part).values().next().value;
}

const statistics = guide('breg-statistics');
const development = guide('run-a-project-with-rstack-dev');

test('the refresh plan accepts notifications for its linked projection', () => {
  const project = parse(read('../../../products/breg/examples/external-views/registry.yaml'));
  const { externalRefresh } = yamlExample(guide('breg-external-projections'), 'externalRefresh');
  for (const { target, sourceChanges } of Object.values(externalRefresh.plans)) {
    const link = project.externalViews[target.view].links.find(({ id }) => id === target.link);
    assert.deepEqual(Object.keys(sourceChanges), [link.projection]);
  }
});

test('publication uses the facility count and keeps protected sums for exact reads', () => {
  const project = parse(read('../../../products/breg/acceptance/facility/registry.yaml'));
  const command = statistics.match(/^.*statistics publish \\\n[\s\S]*?^```$/mu)[0];
  const dataset = command.match(/--dataset (\S+)/u)[1];
  const profile = command.match(/--profile (\S+)/u)[1];
  const grant = project.accessProfiles[profile].permissions.datasets.find((item) => item.dataset === dataset);
  assert.ok(grant.operations.includes('publish'));
  assert.equal(project.statisticalDatasets[dataset].measures, undefined, 'default count');
  const { statisticalDatasets, accessProfiles } = yamlExample(statistics, 'statisticalDatasets');
  const [exact] = accessProfiles['costing-service'].permissions.datasets;
  assert.ok(statisticalDatasets[exact.dataset].exactReads);
  assert.notEqual(exact.dataset, dataset);
  assert.ok(statistics.includes('products/breg/acceptance/facility/registry.yaml'));
});

test('readers see the withdrawal consequences before the irreversible command', () => {
  const withdraw = statistics.indexOf('statistics withdraw ');
  assert.ok(withdraw > 0);
  const before = statistics.slice(statistics.lastIndexOf('\n## ', withdraw), withdraw);
  const warnings = [...before.matchAll(/^:::danger\b([\s\S]*?)^:::$/gmu)];
  assert.ok(warnings.some(([, body]) => body.includes('410 statistical-dataset.version-withdrawn')));
});

test('external PostgreSQL recovery identifies the server without putting its URL in arguments', () => {
  const recover = /^rstack dev stop .*--recover\b/mu;
  const recovery = section(development, recover);
  const stop = recovery.search(recover);
  assert.ok(stop > 0);
  const before = recovery.slice(0, stop);
  assert.ok(before.includes('RSTACK_DEV_DATABASE_URL'));
  assert.ok(before.includes('postgres-identity.json'));
  assert.doesNotMatch(recovery, /--database-url/u);
});

test('the preview guide distinguishes single-dataset reads from the batch API', () => {
  const sample = section(development, /^preview:$/mu);
  const { preview } = yamlExample(sample, 'preview');
  const reads = Object.values(preview.actors).flatMap(({ breg }) => breg?.get ?? []);
  assert.ok(reads.some((route) => route.startsWith('/v1/statistics/')));
  assert.ok(!reads.includes('/v1/statistics:batch-read'));
  assert.ok(sample.includes('POST /v1/statistics:batch-read'));
});

test('returning BReg users can find the replacement development plan before initialising a project', () => {
  const init = development.search(/^rstack breg init /mu);
  assert.ok(init > 0);
  const intro = development.slice(0, init);
  assert.ok(extractLinks(intro).includes(anchor(section(development, /kind: RStackDev/u))));
  for (const name of ['bregctl dev', 'rstack dev', 'dev-clients.yaml', 'dev.yaml']) {
    assert.ok(intro.includes(name), name);
  }
});

test('both the count report and block detail lead to Proposal recovery', () => {
  const changes = read('../src/content/docs/operate/breg-changes.mdx');
  const report = section(changes, /`blockedByDetail`/u);
  const rules = section(guide('breg-proposals'), /`blockedDetail`/u);
  const recovery = anchor(section(changes, /`applicationStatus`/u));
  assert.ok(extractLinks(report).includes(recovery));
  assert.ok(extractLinks(rules).includes(`../../operate/breg-changes/${recovery}`));
  assert.match(rules, /bregctl --format json proposal-retention list --runtime-config \/\S+/u);
});

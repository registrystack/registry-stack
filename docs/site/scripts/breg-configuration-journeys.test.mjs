import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { parse } from 'yaml';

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
  assert.match(before, /:::danger[\s\S]+download[\s\S]*?:::/iu);
});

test('external PostgreSQL recovery identifies the server without putting its URL in arguments', () => {
  const recovery = development.split('\n## Recover a run')[1].split('\n## ')[0];
  const stop = recovery.indexOf('--recover');
  assert.ok(stop > 0);
  const before = recovery.slice(0, stop);
  assert.ok(before.includes('RSTACK_DEV_DATABASE_URL'));
  assert.ok(before.includes('postgres-identity.json'));
  assert.doesNotMatch(recovery, /--database-url/u);
});

test('the preview guide distinguishes single-dataset reads from the batch API', () => {
  const preview = development.split('### Read BReg statistics from a page')[1].split('\n### ')[0];
  assert.ok(preview.includes('/v1/statistics:batch-read'));
  assert.ok(preview.includes('POST'));
});

test('returning BReg users can find the replacement development plan before initialising a project', () => {
  const intro = development.split('rstack breg init')[0];
  for (const name of ['bregctl dev', 'rstack dev', 'dev-clients.yaml', 'dev.yaml', '#write-the-development-plan']) {
    assert.ok(intro.includes(name), name);
  }
});

test('both the count report and block detail lead to Proposal recovery', () => {
  const changes = read('../src/content/docs/operate/breg-changes.mdx');
  const report = changes.split('### Read what a plan does to open Proposals')[1].split('\n## ')[0];
  const rules = guide('breg-proposals').split('### Package activation blocks and apply authority')[1].split('\n## ')[0];
  const recovery = '#recover-a-blocked-proposal';
  assert.ok(changes.includes('## Recover a blocked Proposal'));
  assert.ok(report.includes(`(${recovery})`));
  assert.ok(rules.includes(`(../../operate/breg-changes/${recovery})`));
  assert.match(rules, /bregctl --format json proposal-retention list --runtime-config \/\S+/u);
});

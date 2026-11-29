import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { parse } from 'yaml';
import { checkExcerpt } from './tutorial-runner/excerpt.mjs';
import { readJourney } from './tutorial-runner/page.mjs';

const page = readFileSync(new URL('../src/content/docs/tutorials/first-scheduling.mdx', import.meta.url), 'utf8');
const { steps, errors } = readJourney(page);

test('the Scheduling installer URL uses the selected release tag', () => {
  assert.deepEqual(errors, []);
  const installer = steps.find((step) => step.code?.includes('/scheduling-install.sh'));
  assert.equal(installer?.kind, 'skip', 'source replay skips the published installer');
  assert.match(installer.code, /^tag='<tag>'$/mu);
  assert.match(installer.code, /\/releases\/download\/\$\{tag\}\/scheduling-install\.sh/u);
  assert.ok(steps.some((step) => step.kind === 'run' && step.code === 'schedulingctl --version'));
});

test('the published Scheduling init excerpt shows exactly the v0.48.0 files', () => {
  const published = {
    version: '0.48.0',
    command: 'init',
    template: 'standalone-exact-time',
    created: [
      'scheduling.yaml',
      'runtime.example.yaml',
      'records.yaml',
      'fixtures/counter-stations.yaml',
      'fixtures/fold-day-rebooking.yaml',
    ],
  };
  const excerpt = page.match(/^```json[^\n]*\n(\{\n  "command": "init",\n[\s\S]*?)\n```$/mu)?.[1];
  assert.ok(excerpt, 'the tutorial shows the init report');
  assert.equal(checkExcerpt('json', excerpt, JSON.stringify(published)), null);
  assert.deepEqual(JSON.parse(excerpt).created, published.created);

  const init = steps.find((step) => step.kind === 'run' && step.code.startsWith('schedulingctl init '));
  assert.ok(init, 'the source replay runs init');
  assert.ok(!steps.some((step) => step.kind === 'excerpt' && step.text === excerpt),
    'the release-specific excerpt is checked here because source init also creates the managed dev files');
});

test('the Scheduling tutorial names the journey file referenced by the source starter plan', () => {
  const project = new URL('../../../products/scheduling/examples/standalone-exact-time/', import.meta.url);
  const plan = parse(readFileSync(new URL('dev.yaml', project), 'utf8'));
  assert.equal(parse(readFileSync(new URL(plan.journeyFile, project), 'utf8')).kind, 'RStackJourneys');

  const projectSection = page.split('## Create the project\n')[1].split('## Check the policy\n')[0];
  assert.ok(projectSection.includes('`dev.yaml`'));
  assert.ok(projectSection.includes('`journeyFile`'));
  assert.ok(projectSection.includes('`' + plan.journeyFile + '`'));
});

import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { test } from 'node:test';
import { parse } from 'yaml';
import { readJourney } from './tutorial-runner/page.mjs';

const page = readFileSync(new URL('../src/content/docs/tutorials/first-scheduling.mdx', import.meta.url), 'utf8');
const { steps, errors } = readJourney(page);
const project = new URL('../../../products/scheduling/examples/standalone-exact-time/', import.meta.url);
const projectSection = page.split('## Create the project\n')[1].split('## Check the policy\n')[0];

test('Scheduling offers verification before the latest installer and an exact tag for deployments', () => {
  assert.deepEqual(errors, []);
  const installer = steps.find((step) => step.code?.includes('/scheduling-install.sh'));
  assert.equal(installer?.kind, 'skip', 'source replay skips the published installer');
  assert.match(installer.code, /\/releases\/latest\/download\/scheduling-install\.sh/u);
  const before = page.split(installer.code)[0];
  assert.match(before, /\/release\/VERIFY\.md/);
  assert.match(before, /SCHEDULING_ASSET_DIR="\$PWD" bash scheduling-install\.sh/);
  const operator = readFileSync(new URL('../src/content/docs/operate/scheduling.mdx', import.meta.url), 'utf8');
  assert.match(operator, /^tag='<tag>'$/mu);
  assert.match(operator, /\/releases\/download\/\$\{tag\}\/scheduling-install\.sh/u);
  assert.ok(steps.some((step) => step.kind === 'run' && step.code === 'schedulingctl --version'));
});

test('the offline Scheduling exercise describes the files in the exact-time starter', () => {
  const init = steps.find((step) => step.kind === 'run' && step.code.startsWith('schedulingctl init '));
  assert.match(init.code, /--template standalone-exact-time\b/);
  const fixtures = readdirSync(new URL('fixtures/', project));
  assert.deepEqual(fixtures.sort(), ['counter-stations.yaml', 'fold-day-rebooking.yaml']);
  for (const file of ['scheduling.yaml', 'runtime.example.yaml', 'records.yaml']) {
    assert.ok(existsSync(new URL(file, project)), file);
    assert.ok(projectSection.includes('`' + file + '`'), file);
  }
  assert.ok(projectSection.includes('`fixtures/`'));
  assert.ok(steps.some((step) => step.kind === 'edit' && step.path === 'scheduling/fixtures/counter-stations.yaml'));
});

test('the Scheduling tutorial names the journey file referenced by the source starter plan', () => {
  const plan = parse(readFileSync(new URL('dev.yaml', project), 'utf8'));
  assert.equal(parse(readFileSync(new URL(plan.journeyFile, project), 'utf8')).kind, 'RStackJourneys');

  assert.ok(projectSection.includes('`dev.yaml`'));
  assert.ok(projectSection.includes('`' + plan.journeyFile + '`'));
});

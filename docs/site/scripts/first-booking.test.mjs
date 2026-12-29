import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { test } from 'node:test';
import { parse } from 'yaml';
import { readJourney } from './tutorial-runner/page.mjs';

const page = readFileSync(new URL('../src/content/docs/tutorials/first-booking.mdx', import.meta.url), 'utf8');
const { steps, errors } = readJourney(page);
const project = new URL('../../../products/booking/examples/standalone-exact-time/', import.meta.url);
const projectSection = page.split('## Create the project\n')[1].split('## Check the policy\n')[0];

test('Booking offers verification before the latest installer and an exact tag for deployments', () => {
  assert.deepEqual(errors, []);
  const installer = steps.find((step) => step.code?.includes('/booking-install.sh'));
  assert.equal(installer?.kind, 'skip', 'source replay skips the published installer');
  assert.match(installer.code, /\/releases\/latest\/download\/booking-install\.sh/u);
  const before = page.split(installer.code)[0];
  assert.match(before, /\/release\/VERIFY\.md/);
  assert.match(before, /BOOKING_ASSET_DIR="\$PWD" bash booking-install\.sh/);
  const operator = readFileSync(new URL('../src/content/docs/operate/booking.mdx', import.meta.url), 'utf8');
  assert.match(operator, /^tag='<tag>'$/mu);
  assert.match(operator, /\/releases\/download\/\$\{tag\}\/booking-install\.sh/u);
  assert.ok(steps.some((step) => step.kind === 'run' && step.code === 'bookingctl --version'));
});

test('the offline Booking exercise describes the files in the exact-time starter', () => {
  const init = steps.find((step) => step.kind === 'run' && step.code.startsWith('bookingctl init '));
  assert.match(init.code, /--template standalone-exact-time\b/);
  const fixtures = readdirSync(new URL('fixtures/', project));
  assert.deepEqual(fixtures.sort(), ['counter-stations.yaml', 'fold-day-rebooking.yaml']);
  for (const file of ['booking.yaml', 'runtime.example.yaml', 'records.yaml']) {
    assert.ok(existsSync(new URL(file, project)), file);
    assert.ok(projectSection.includes('`' + file + '`'), file);
  }
  assert.ok(projectSection.includes('`fixtures/`'));
  assert.ok(steps.some((step) => step.kind === 'edit' && step.path === 'booking/fixtures/counter-stations.yaml'));
});

test('the Booking tutorial names the journey file referenced by the source starter plan', () => {
  const plan = parse(readFileSync(new URL('dev.yaml', project), 'utf8'));
  assert.equal(parse(readFileSync(new URL(plan.journeyFile, project), 'utf8')).kind, 'RStackJourneys');

  assert.ok(projectSection.includes('`dev.yaml`'));
  assert.ok(projectSection.includes('`' + plan.journeyFile + '`'));
});

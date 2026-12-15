import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { parse } from 'yaml';
import { applyEdit } from './tutorial-runner/edit.mjs';
import { frontmatter } from './tutorial-runner/gate.mjs';
import { readJourney } from './tutorial-runner/page.mjs';

const tutorial = (slug) => readFileSync(new URL(`../src/content/docs/tutorials/${slug}.mdx`, import.meta.url), 'utf8');
const application = tutorial('request-evidence-from-an-application');
const { steps, errors } = readJourney(application);
const access = 'control-who-can-request-evidence';
const accessPage = tutorial(access);
const { steps: accessSteps, errors: accessErrors } = readJourney(accessPage);

test('the two applications use values from the development run without parsing terminal reports', () => {
  assert.deepEqual(accessErrors, []);
  for (const [page, journey] of [[accessPage, accessSteps], [application, steps]]) {
    assert.equal(journey.find((step) => step.kind === 'run').cwd, 'standalone');
    assert.doesNotMatch(page, /\b(?:jq|awk|headers_for|run\.json)\b|--format json|\$\(/u);
    const age = journey.find((step) => step.captures?.[0].placeholder === '<age-headers>');
    assert.equal(age.captures[0].before, 'evidence headers ');
    assert.ok(journey[age.runIndex].code.endsWith('rstack dev token "<run-id>" --as age-checker'));
  }
  const start = accessSteps.findIndex((step) => step.code === 'rstack dev start .');
  assert.ok(start > 0);
  const summary = accessSteps.filter((step) => step.kind === 'capture' && step.runIndex === start)
    .flatMap((step) => step.captures.map(({ before, placeholder, after }) => before + placeholder + after));
  assert.deepEqual(summary, ['Run <run-id> ready', 'evidence <evidence-url>', 'Runtime config evidence <runtime-file>']);
  const region = accessSteps.find((step) => step.captures?.[0].placeholder === '<region-headers>');
  assert.equal(accessSteps[region.runIndex].code, 'rstack dev token "<run-id>" --as region-router');
  const allowed = accessSteps.find((step) => step.code?.includes('region-by-router.response'));
  assert.ok(allowed.code.includes('--header "@<region-headers>"'));
});

test('the local application reuses the age checker from the access tutorial', () => {
  assert.deepEqual(errors, []);
  assert.equal(frontmatter(application).tutorial_test.after, `tutorials/${access}`);
  assert.ok(application.includes(`(../${access}/)`));
  const edit = accessSteps.find((step) => step.path === 'dev.yaml');
  const starter = new URL('../../../products/evidence/examples/standalone/dev.yaml', import.meta.url);
  const plan = applyEdit(readFileSync(starter, 'utf8'), edit.before, edit.after);
  assert.equal(plan.error, undefined);
  assert.deepEqual(parse(plan.text).people['age-checker'].roles, ['age-checker-service']);
  const appended = (path) => parse(accessSteps.find((step) => step.path === path).text);
  assert.deepEqual(appended('service.yaml')['age-checker-service'].accessProfiles.evidence, ['age-checker-service']);
  const { grants } = appended('dev-authority.yaml')['age-checker-service'];
  assert.deepEqual(grants.map(({ definition, purpose }) => [definition, purpose]), [['adult-status', 'age-check']]);

  const commands = steps.filter((step) => step.kind === 'run').map((step) => step.code).join('\n');
  assert.ok(!steps.some((step) => step.kind === 'edit' || step.background));
  assert.doesNotMatch(commands, /dev (?:start|stop)\b/u);
  assert.ok(commands.includes('--header "@<age-headers>"'));
  assert.ok(commands.includes('python3 request_adult_status.py "<evidence-url>" "<age-headers>" .evidence/requests/age-checker'));
});

test('after the refusal the reader can continue with the same age checker in Python', () => {
  assert.ok(accessPage.includes('(../request-evidence-from-an-application/)'));
  const refusal = accessSteps.find((step) => step.code?.includes('region-by-age-checker.response'));
  assert.equal(refusal.exit, 1);
  assert.ok(refusal.code.includes('--header "@<age-headers>"'));
});

test('the deployed profile includes the required token issuer identifier', () => {
  const profile = steps.find((step) => step.code?.includes('rstack evidence client profile create'));
  assert.match(profile.code, /--client-assertion-audience \S+/u);
});

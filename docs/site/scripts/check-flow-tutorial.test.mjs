import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { extractFlowJourney } from './check-flow-tutorial.mjs';

const guide = readFileSync(new URL('../src/content/docs/start/flow.mdx', import.meta.url), 'utf8');
const { scripts } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

test('the current docs gate checks Flow and leaves Coordinator generation to archives', () => {
  assert.match(scripts['check:source'], /npm run check:tutorial:flow:dry-run/);
  assert.doesNotMatch(scripts['check:source'], /tutorial:coordinator/);
  assert.doesNotMatch(scripts['generate:source'], /generate-coordinator-configuration/);
  assert.equal(scripts['check:tutorial:flow:dry-run'], scripts['check:tutorial:flow'] + ' --dry-run');
});

test('the reader breaks the mapping before checking and restores it before retesting', () => {
  const steps = extractFlowJourney(guide);
  assert.deepEqual(steps.map((step) => step.type), [
    'install', 'help', 'init', 'test', 'inspect', 'break', 'refusal', 'repair', 'check', 'test', 'renewal',
  ]);
  assert.match(steps[5].text, /read\.application/);
  assert.match(steps[7].text, /review\.receipt/);
});

test('a missing refusal or an extra command cannot silently pass extraction', () => {
  assert.throws(() => extractFlowJourney(guide.replace('flow check permits', '')), /expected flow check permits/);
  assert.throws(() => extractFlowJourney(guide.replace('flow inspect permits', 'flow inspect permits\nflow test permits')),
    /expected .*mapping/);
});

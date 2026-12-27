// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cp, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { edit, summary } from './edit.mjs';

const quote = new URL('../../examples/quote/', import.meta.url);
const fixture = await mkdtemp(join(tmpdir(), 'flow-modeler-'));
const processFile = join(fixture, 'processes/quote.bpmn');
const decisionFile = join(fixture, 'decisions/fee_band.dmn');
const flow = process.env.FLOW || 'flow';

function run(action, code = 0) {
  const cmd = spawnSync(flow, [action, fixture, '--format', 'json', '--deny-warnings'], {
    encoding: 'utf8',
  });
  if (cmd.error) throw cmd.error;
  assert.equal(cmd.stderr, '');
  const report = JSON.parse(cmd.stdout);
  assert.equal(cmd.status, code, JSON.stringify(report.diagnostics));
  assert.equal(report.ok, code === 0);
  assert.equal(report.diagnostics.length === 0, code === 0);
  return report;
}

async function check({ process, decision }) {
  await writeFile(processFile, process);
  await writeFile(decisionFile, decision);
  const model = run('check');
  const tested = run('test');
  assert.equal(model.digest, tested.digest);
  const definition = 'sha256:' + createHash('sha256').update(process).digest('hex');
  for (const report of [model, tested]) {
    assert.deepEqual(report.plan.composition.definitions, { quote: definition });
  }
  // Compare executable semantics separately from the just-verified source pin.
  delete tested.plan.composition.definitions;
  assert.equal(Object.keys(tested.examples).length, 2);
  assert.equal(tested.examples['examples/quote-ordinary.json'].output.band, 'higher');
  assert.equal(tested.examples['examples/quote-missing.json'].output.band, 'missing');
  return tested;
}

try {
  const result = await edit();
  const { original, saved, edited, changedRule } = result;
  await cp(quote, fixture, { recursive: true });

  // Reproduce the legacy editor refusal without changing the BPMN source.
  run('check');
  await writeFile(decisionFile, saved.decision);
  const [legacy] = run('check', 1).diagnostics;
  assert.equal(legacy.code, 'flow.xml.unsupported');
  assert.equal(legacy.objectId, 'bands');
  assert.equal(legacy.source.line, 4);
  assert.equal(legacy.source.column, 5);

  const project = join(fixture, 'flow.yaml');
  await writeFile(project, (await readFile(project, 'utf8')).replaceAll('v1alpha1', 'v1alpha2'));
  for (const name of await readdir(join(fixture, 'examples'))) {
    const path = join(fixture, 'examples', name);
    const example = JSON.parse(await readFile(path));
    example.apiVersion = example.apiVersion.replace('v1alpha1', 'v1alpha2');
    delete example.responses;
    example.events = [];
    await writeFile(path, JSON.stringify(example));
  }

  const before = await check(original);
  const after = await check(saved);
  // Byte changes need fresh approval even when the executable plan is identical.
  assert.notEqual(before.digest, after.digest);
  assert.deepEqual(before.plan, after.plan);
  assert.deepEqual(before.examples, after.examples);
  const updated = await check(edited);
  assert.notEqual(updated.digest, after.digest);
  const expected = structuredClone(before.plan);
  expected.processes.quote.steps.fee.label = 'Classify counter request';
  expected.decisions.fee_band.label = 'Counter fee band';
  assert.deepEqual(updated.plan, expected);
  assert.deepEqual(updated.examples, after.examples);

  // The same editors can make a real behavior change. It must surface.
  await writeFile(decisionFile, changedRule);
  const mismatch = run('test', 1);
  assert.equal(mismatch.examples['examples/quote-ordinary.json'].output.band, 'lower');
  assert.ok(mismatch.diagnostics.some(d => d.code === 'flow.example.mismatch' && d.field === 'fee.band'));
  await writeFile(decisionFile, edited.decision);
  await writeFile(processFile, edited.process.replace('<flow:input ', '<flow:input unsupported="sensitive-canary" '));
  const [unsupported] = run('check', 1).diagnostics;
  assert.equal(unsupported.code, 'flow.xml.unsupported');
  assert.equal(unsupported.objectId, 'fee');
  assert.equal(unsupported.file, 'processes/quote.bpmn');
  assert.ok(unsupported.source.line > 1 && unsupported.source.column > 1);
  assert.ok(!JSON.stringify(unsupported).includes('sensitive-canary'));
  console.log(JSON.stringify({
    ...summary(result),
    before: before.digest, saved: after.digest, edited: updated.digest,
    examples: 2, refusals: [legacy.code, mismatch.diagnostics[0].code, unsupported.code],
  }));
} finally {
  await rm(fixture, { recursive: true });
}

// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cp, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { edit, projectDir, summary } from './edit.mjs';

const root = await mkdtemp(join(tmpdir(), 'flow-modeler-'));
const quote = join(root, 'quote');
const processFile = join(quote, 'processes/quote.bpmn');
const decisionFile = join(quote, 'decisions/fee_band.dmn');
const flow = process.env.FLOW || 'flow';
const hash = data => 'sha256:' + createHash('sha256').update(data).digest('hex');

function run(action, directory, code = 0, ...args) {
  const cmd = spawnSync(flow, [action, directory, '--format', 'json', '--deny-warnings', ...args], {
    encoding: 'utf8', maxBuffer: 8 * 1024 * 1024,
  });
  if (cmd.error) throw cmd.error;
  assert.ok(!cmd.stderr, 'Unexpected CLI error stream');
  let report;
  try { report = JSON.parse(cmd.stdout); } catch { assert.fail('Expected one JSON report'); }
  assert.equal(report.kind, 'FlowReport');
  assert.match(report.apiVersion, /^id\.registrystack\.org\/formats\/flow\/report\/v1alpha[12]$/);
  assert.equal(cmd.status, code, action + ' returned ' + report.diagnostics.map(d => d.code).join(', '));
  assert.equal(report.ok, code === 0);
  assert.equal(report.diagnostics.length === 0, code === 0);
  return report;
}

// Inspect the actual built plan. A public CLI report may intentionally withhold
// parts of a simulation, especially when an example fails.
async function checked(directory) {
  const check = run('check', directory);
  const tested = run('test', directory);
  assert.equal(tested.digest, check.digest);
  const out = join(await mkdtemp(join(root, 'build-')), 'package');
  const built = run('build', directory, 0, '--output', out);
  assert.match(built.digest, /^sha256:[0-9a-f]{64}$/);
  assert.equal(built.digest, check.digest);
  const plan = JSON.parse(await readFile(join(out, 'plan.json')));
  if (plan.composition) {
    // Normalize only the independently verified exact source pins. Every other
    // field, including operations, inputs, outputs, authority, timers and routes,
    // participates in comparison.
    const expected = {};
    for (const [id, process] of Object.entries(plan.processes)) {
      expected[id] = hash(await readFile(join(directory, process.definition.file)));
    }
    assert.deepEqual(plan.composition.definitions, expected);
    delete plan.composition.definitions;
  }
  return { plan, digest: built.digest, examples: tested.examples, reportFormat: tested.apiVersion };
}

function unchanged(original, next, labels = []) {
  const expected = structuredClone(original.plan);
  for (const diagram of labels) {
    if (diagram.label) expected.processes[diagram.process].steps[diagram.step].label = diagram.label;
    if (diagram.decision) expected.decisions[diagram.decision].label = diagram.title;
  }
  // Suppress diffs containing mapped values or owner observations.
  assert.ok(isDeepStrictEqual(next.plan, expected), 'The compiled executable meaning changed');
  assert.ok(isDeepStrictEqual(next.examples, original.examples), 'The simulated outcome changed');
}

async function checkQuote({ process, decision }) {
  await writeFile(processFile, process);
  await writeFile(decisionFile, decision);
  return checked(quote);
}

const routes = {
  fees: {
    fees: 'start fee second second/begin second/fee second/classified pause others done',
  },
  renewal: {
    success: 'start read review review_route renew done',
    declined: 'start read review review_route review_rejected',
  },
  'renewal-findings': {
    success: 'start read verify verify_route inspect inspect_route eligibility eligible decide review_route renew done',
    declined: 'start read verify verify_route inspect inspect_route eligibility eligible decide review_route review_rejected',
  },
  'waiting-room': {
    clear: 'start assess assess/begin assess/choose assess/pass choose objection_period accepted',
    blocked: 'start assess assess/begin assess/choose assess/refer choose referred',
  },
};

function disclosure(call) {
  const settings = {
    read: { projection: 'renewal' },
    verify: { office: 'licensing', policy: 'filing_check', version: '1' },
    inspect: { office: 'licensing', policy: 'site_visit', version: '1' },
    review: { office: 'licensing', policy: 'licence_renewal', version: '1' },
    decide: { office: 'licensing', policy: 'licence_renewal', version: '1' },
    renew: { action: 'renew_licence' },
  }[call.step];
  assert.ok(settings, 'An unexpected task needs disclosure review');
  const purpose = call.step === 'read' ? 'submitted-record'
    : call.operation === 'offices.ask' ? 'inspection' : 'renewal';
  return {
    operation: call.operation, recipient: 'licensing', purpose, settings,
    fields: Object.keys(call.values).sort(),
    verifiedInitiator: call.operation.startsWith('offices.'),
  };
}

async function exercise(project, directory) {
  const result = await checked(directory);
  // Check stronger, independent route and disclosure assertions on a second
  // copy. Preserve the actual reviewed project and its original package digest.
  const asserted = await mkdtemp(join(root, 'assert-'));
  await cp(directory, asserted, { recursive: true });
  for (const [name, path] of Object.entries(routes[project])) {
    const file = join(asserted, 'examples', name + '.json');
    const doc = JSON.parse(await readFile(file));
    doc.expect.route = path.split(' ');
    assert.equal(doc.expect.route.at(-1), doc.expect.end);
    doc.expect.disclosures = Object.fromEntries(doc.expect.calls.map(call => [call.step, disclosure(call)]));
    await writeFile(file, JSON.stringify(doc));
  }
  run('test', asserted);
  if (project === 'fees') {
    // All five item outcomes, the parent band and the child's explanation
    // are already asserted in the checked, unchanged fees.json.
    const simulation = result.examples['examples/fees.json'];
    assert.deepEqual(simulation.rule, {});
    assert.deepEqual(simulation.matchedRules, {
      fee: ['ordinary'], 'second/fee': ['ordinary'],
      'others[0]': ['ask'], 'others[1]': ['before'], 'others[2]': ['discount'],
      'others[3]': ['ordinary'], 'others[4]': ['after'],
    });
    assert.deepEqual(simulation.values, {});
  }
  return result;
}

async function roundtrip(project, diagrams, fees) {
  const directory = join(root, project);
  await cp(projectDir(project), directory, { recursive: true });
  const table = join(directory, 'decisions/levels.dmn');
  if (fees) {
    await mkdir(join(directory, 'decisions'));
    await writeFile(table, fees.xml);
  }
  const original = await exercise(project, directory);
  if (project === 'renewal-findings') {
    assert.equal(original.plan.processes.renewal_findings.timers.verify.seconds, 172800);
    assert.equal(original.plan.processes.renewal_findings.timers.inspect.seconds, 259200);
  } else if (project === 'waiting-room') {
    assert.equal(original.plan.processes.accept.steps.objection_period.wait.waitForSeconds, 1209600);
  }
  const stages = { original: original.digest };
  for (const stage of ['xml', 'saved', 'edited', 'reopened']) {
    for (const diagram of diagrams) await writeFile(join(directory, diagram.relative), diagram[stage]);
    // During the geometry edit, keep the exact saved DMN bytes pinned.
    if (fees && stage !== 'edited') await writeFile(table, fees[stage]);
    const next = await exercise(project, directory);
    unchanged(original, next, ['edited', 'reopened'].includes(stage) ? diagrams : []);
    stages[stage] = next.digest;
  }
  assert.notEqual(stages.original, stages.xml);
  assert.notEqual(stages.xml, stages.saved);
  assert.notEqual(stages.saved, stages.edited);
  const review = {
    project, diagrams: diagrams.length, examples: Object.keys(routes[project]).length,
    normalizedPlanDigest: hash(JSON.stringify(original.plan)), stages,
  };
  if (fees) {
    // Changing only the second output keeps the fee band but must invalidate
    // both the child's explanation and the affected row of the mapped list.
    await writeFile(table, fees.changed);
    const changed = run('test', directory, 1);
    const failed = ['second/fee.reason', 'others.fees'];
    for (const field of failed) {
      const pointer = '/expect/values/' + field.replaceAll('/', '~1');
      assert.ok(changed.diagnostics.some(d => d.code === 'flow.example.mismatch' &&
        (d.field === field || d.path === pointer)), 'Expected a mismatch for ' + field);
    }
    assert.equal(changed.diagnostics.length, failed.length);
    review.matchedRules = original.examples['examples/fees.json'].matchedRules;
    review.rejectedEdit = changed.diagnostics.map(({ code, path }) => ({ code, path }));
  }
  return review;
}

function placed(problem, id, file) {
  assert.equal(problem.code, 'flow.xml.unsupported');
  assert.ok(problem.objectId === id || problem.path === '/' + id);
  assert.ok((problem.file || problem.source.file).endsWith(file));
  assert.ok(problem.source.line > 1 && problem.source.column > 1);
  assert.ok(!JSON.stringify(problem).includes('sensitive-canary'));
}

try {
  const result = await edit();
  const { original, saved, edited, changedRule, projects } = result;
  await cp(new URL('../../examples/quote/', import.meta.url), quote, { recursive: true });

  // Reproduce the legacy editor refusal without changing the BPMN source.
  run('check', quote);
  await writeFile(decisionFile, saved.decision);
  const [legacy] = run('check', quote, 1).diagnostics;
  placed(legacy, 'bands', 'decisions/fee_band.dmn');
  assert.equal(legacy.source.line, 4);
  assert.equal(legacy.source.column, 5);

  const project = join(quote, 'flow.yaml');
  await writeFile(project, (await readFile(project, 'utf8')).replaceAll('v1alpha1', 'v1alpha2'));
  for (const name of await readdir(join(quote, 'examples'))) {
    const path = join(quote, 'examples', name);
    const example = JSON.parse(await readFile(path));
    example.apiVersion = example.apiVersion.replace('v1alpha1', 'v1alpha2');
    delete example.responses;
    example.events = [];
    await writeFile(path, JSON.stringify(example));
  }

  const before = await checkQuote(original);
  const after = await checkQuote(saved);
  // A formatting-only change also requires fresh approval.
  assert.notEqual(before.digest, after.digest);
  unchanged(before, after);
  const updated = await checkQuote(edited);
  assert.notEqual(updated.digest, after.digest);
  unchanged(before, updated, [
    { process: 'quote', step: 'fee', label: 'Classify counter request' },
    { decision: 'fee_band', title: 'Counter fee band' },
  ]);

  // A rule edit must break the old assertion. The actual unreviewed output
  // never needs to appear in the report to demonstrate this failure.
  await writeFile(decisionFile, changedRule);
  const mismatch = run('test', quote, 1);
  assert.ok(mismatch.diagnostics.some(d => d.code === 'flow.example.mismatch' &&
    (d.field === 'fee.band' || d.path === '/expect/values/fee.band')));
  await writeFile(decisionFile, edited.decision);
  for (const source of [
    edited.process.replace('<flow:input ', '<flow:input unsupported="sensitive-canary" '),
    result.unknown,
    result.retained,
  ]) {
    await writeFile(processFile, source);
    placed(run('check', quote, 1).diagnostics[0], 'fee', 'processes/quote.bpmn');
  }

  const checkedProjects = [];
  for (const project of Object.keys(routes)) {
    const diagrams = projects.filter(d => d.project === project);
    assert.ok(diagrams.length > 0);
    checkedProjects.push(await roundtrip(project, diagrams, project === 'fees' ? result.fees : undefined));
  }
  console.log(JSON.stringify({
    ...summary(result), reportFormat: before.reportFormat,
    before: before.digest, saved: after.digest, edited: updated.digest,
    examples: 2, refusals: [legacy.code, mismatch.diagnostics[0].code, 'flow.xml.unsupported'],
    checkedProjects,
  }));
} finally {
  await rm(root, { recursive: true });
}

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { parse } from 'yaml';

import { eventConfiguration } from '../src/lib/breg-event-reference.mjs';
import { readJourney } from './tutorial-runner/page.mjs';

const read = (path) => readFileSync(new URL(path, import.meta.url), 'utf8');
const configuration = JSON.parse(read('../src/data/generated/breg-configuration.json'));
const tables = parse(read('../src/data/breg-events.yaml'));
const page = read('../src/content/docs/reference/breg-api.mdx');
// Hook binding is an operator task with a page of its own, beside the
// deploy page, so the declaration side (configure) and the reference both
// point a reader at that page rather than at a section of the deploy page.
const webhookGuide = read('../src/content/docs/operate/breg-webhooks.mdx');
const configurationGuide = read('../src/content/docs/configure/breg.mdx');

test('event fields reuse both complete native schema selections without changing definitions', () => {
  const before = structuredClone(configuration);
  const selected = eventConfiguration(configuration);
  const cases = [
    ['module', 'recordTypes.*.hooks[].'],
    ['project', 'actions.*.execution.proposal.hooks[].'],
  ];
  assert.equal(selected.length, cases.length);
  for (const [index, [contractId, prefix]] of cases.entries()) {
    const contract = configuration.contracts.find((entry) => entry.id === contractId);
    const source = contract.fields.filter((field) => field.key_path.startsWith(prefix));
    assert.ok(source.length > 0);
    assert.equal(selected[index].file, contract.file);
    assert.deepEqual(selected[index].fields, source.map((field) => ({
      ...field, key_path: field.key_path.slice(prefix.length),
    })));
    assert.equal(selected[index].field_count, source.length);
  }
  assert.deepEqual(configuration, before);
  assert.throws(() => eventConfiguration({ contracts: [] }), /missing/);
  assert.throws(() => eventConfiguration({ contracts: [{ id: 'module', fields: [] }] }), /empty/);
});

test('protocol tables are generated, rectangular, and all included in the reference', () => {
  assert.deepEqual(JSON.parse(read('../src/data/generated/breg-events.json')), tables);
  assert.equal(new Set(tables.map((table) => table.id)).size, tables.length);
  for (const table of tables) {
    assert.ok(table.columns.length >= 2 && table.columns.length <= 5, table.id);
    assert.ok(table.rows.length > 0, table.id);
    assert.ok(table.columns.every((column) => typeof column === 'string' && column.length > 0));
    for (const row of table.rows) {
      assert.equal(row.length, table.columns.length, table.id);
      assert.ok(row.every((cell) => typeof cell === 'string' && cell.length > 0), table.id);
    }
  }
  const rendered = [...page.matchAll(/<EventReferenceTable id="([^"]+)"/g)].map((match) => match[1]);
  assert.deepEqual(rendered.sort(), tables.map((table) => table.id).sort());
});

test('trigger matrix covers the schema enum and the trigger-specific snapshot rules', () => {
  const fields = eventConfiguration(configuration)[0].fields;
  const trigger = fields.find((field) => field.key_path === 'trigger');
  const rows = tables.find((table) => table.id === 'triggers').rows;
  assert.deepEqual(rows.map((row) => row[0].replaceAll('`', '')), trigger.values);
  assert.deepEqual(rows.map((row) => row.slice(1)), [
    ['Not allowed', 'Not allowed', 'Allowed', 'After'],
    ['Allowed', 'Allowed', 'Allowed', 'After'],
    ['Not allowed', 'Not allowed', 'Not allowed', 'None. `values` is empty.'],
    ['Not allowed', 'Allowed', 'Not allowed', 'Before'],
  ]);
});

test('Proposal payload fields match the closed native schema and omit retired request data', () => {
  const schema = JSON.parse(read('../../../products/breg/generated/event-schemas/proposal-lifecycle.schema.json'));
  const { columns, rows } = tables.find((table) => table.id === 'proposal-payload');
  const codeValues = (cell) => Array.from(cell.matchAll(/`([^`]+)`/g), (match) => match[1]);
  const fields = (entries) => entries.flatMap(([field]) => codeValues(field)).sort();
  assert.equal(schema.additionalProperties, false);
  assert.deepEqual(fields(rows), Object.keys(schema.properties).sort(), 'Proposal event properties');

  const requiredColumn = columns.indexOf('Required');
  const typeColumn = columns.indexOf('Type');
  assert.deepEqual(fields(rows.filter((row) => row[requiredColumn] === 'Yes')), [...schema.required].sort());

  const transition = rows.find(([field]) => field === '`transition`');
  assert.deepEqual(codeValues(transition[typeColumn]), schema.properties.transition.enum);

  const messageFrom = rows.find(([field]) => field === '`messageFrom`');
  assert.deepEqual(codeValues(messageFrom[typeColumn]), schema.properties.messageFrom.enum);
  assert.equal(messageFrom[requiredColumn], 'Only on `messaged`');
  assert.deepEqual(schema.if, { properties: { transition: { const: 'messaged' } } });
  assert.deepEqual(schema.then, { required: ['messageFrom'] });
  assert.deepEqual(schema.else, { not: { required: ['messageFrom'] } });

  const fromBlockedReason = rows.find(([field]) => field === '`fromBlockedReason`');
  assert.deepEqual(codeValues(fromBlockedReason[typeColumn]), schema.properties.fromBlockedReason.enum);
  assert.deepEqual(schema.dependentSchemas, { fromBlockedReason: { properties: { transition: { const: 'blocked' } } } });

  const recordPayload = tables.find((table) => table.id === 'payload').rows.map((row) => row[0]);
  assert.ok(recordPayload.includes('`recordType`'));
  assert.ok(!recordPayload.includes('`entity`'));
  assert.ok(!JSON.stringify(tables).includes('request-lifecycle'));
});

test('header lookup covers the exact platform event request header inventory', () => {
  const source = read('../../../crates/registry-platform-httputil/src/destination.rs');
  const start = source.indexOf('const SIGNED_EVENT_HEADERS');
  const end = source.indexOf('fn closed_signed_event_headers(', start);
  assert.ok(start >= 0 && end > start);
  const names = [...source.slice(start, end).matchAll(/name: "([^"]+)"/g)]
    .map((match) => match[1]).sort();
  const documented = tables.find((table) => table.id === 'headers').rows
    .map((row) => row[0].replaceAll('`', '').toLowerCase()).sort();
  assert.ok(names.length > 0);
  assert.deepEqual(documented, names);
});

test('webhook setup and contract lookup have separate connected pages', () => {
  assert.match(webhookGuide, /doc_type: how-to/);
  assert.match(webhookGuide, /bregctl hook replay/);
  assert.match(webhookGuide, /\.\.\/\.\.\/reference\/breg-api\//);
  assert.match(page, /doc_type: reference/);
  assert.match(page, /\.\.\/\.\.\/operate\/breg-webhooks\//);
  assert.doesNotMatch(page, /```sh/);
  assert.match(configurationGuide, /\.\.\/\.\.\/operate\/breg-webhooks\//);
});

test('the facility guide uses the generated registration journey before the separate transfer example', () => {
  const [starter, transfer] = configurationGuide.split('## Optional transfer example');
  assert.ok(starter.includes('rstack breg init --template facility-registry facility'));
  assert.ok(starter.includes('rstack breg check facility'));
  assert.match(starter, /passes with no open warnings/);
  assert.doesNotMatch(starter, /operator-administrator|transfer-facility/);
  const journeys = parse(read('../../../products/breg/examples/facility/tests/journeys.yaml')).journeys;
  const { steps } = journeys.find(({ id }) => id === 'register-facility');
  const registration = steps.find(({ action }) => action === 'register-facility');
  for (const step of [steps.find(({ id }) => id === 'create-operator'), registration]) {
    assert.ok(starter.includes('`' + step.accessProfile + '`'));
  }
  const excerpt = starter.match(/```yaml [^\n]*test-excerpt="facility\/tests\/journeys.yaml"\n([\s\S]*?)\n```/);
  assert.ok(excerpt, 'show the generated journey input');
  assert.deepEqual(parse(excerpt[1]).input, registration.request.input);
  assert.match(transfer, /facility-registry-actions/);
  assert.match(transfer, /transfer-facility/);
});

test('facility follow-ups reuse the checked project through rstack', () => {
  for (const name of ['breg-access', 'breg-actions', 'breg-journeys']) {
    const guide = read(`../src/content/docs/configure/${name}.mdx`);
    assert.equal(parse(guide.split('---')[1]).tutorial_test.after, 'configure/breg', name);
    assert.ok(guide.includes('../breg/#start-from-the-facility-template'), name);
    const { steps, errors } = readJourney(guide);
    assert.deepEqual(errors, [], name);
    const commands = steps.filter((step) => step.kind === 'run').map((step) => step.code).join('\n');
    assert.doesNotMatch(commands, /^(?:bregctl\b|rstack breg init\b)/mu, name);
    if (name === 'breg-access') assert.match(commands, /^rstack breg generate odrl facility /mu);
    if (name === 'breg-actions') assert.ok(guide.includes('../breg-journeys/#test-a-scripted-action-plan'));
  }
});

test('the offline webhook sample and runtime binding use the same shipped event', () => {
  assert.equal(parse(webhookGuide.split('---')[1]).tutorial_test.checkout, true);
  const project = 'products/breg/examples/future-activation';
  const { recordTypes } = parse(read(`../../../${project}/registry.yaml`));
  const [event] = recordTypes.service.hooks;
  assert.ok(webhookGuide.includes(`rstack breg hook sample ${project} --event ${event.id}`));
  const declaration = webhookGuide.match(/\x60\x60\x60yaml[^\n]*\n( +hooks:[\s\S]+?)\n\x60\x60\x60/);
  assert.ok(declaration, 'include the hook excerpt');
  assert.deepEqual(parse(declaration[1]).hooks, [event]);
  const runtime = webhookGuide.match(/\x60\x60\x60yaml title="runtime.yaml"\n([\s\S]+?)\n\x60\x60\x60/);
  assert.deepEqual(Object.keys(parse(runtime[1]).destinations.hooks), [event.handler.destinationId]);
  assert.match(webhookGuide, /v1,<computed-at-delivery>/);
});

test('the journey checks the starter refusal and links the generated schemas', () => {
  const guide = read('../src/content/docs/configure/breg-journeys.mdx');
  assert.equal(parse(guide.split('---')[1]).tutorial_test.after, 'configure/breg');
  const { journeys } = parse(read('../../../products/breg/examples/facility/tests/journeys.yaml'));
  const { steps } = journeys.find(({ id }) => id === 'register-facility');
  const excerpt = guide.match(/```yaml [^\n]*test-excerpt="facility\/tests\/journeys.yaml"\n([\s\S]*?)\n```/);
  assert.deepEqual(parse(excerpt[1]), [steps.find(({ id }) => id === 'conceal-foreign-facility')]);
  assert.ok(guide.includes('../../reference/breg-configuration/#journeys'));
  assert.ok(guide.includes('../../reference/cli/bregctl/explain/'));
  assert.ok(guide.includes('products/breg/contracts/explain'));
});

test('the module example pins the extension and leads to its generated keys', () => {
  const project = 'products/breg/fixtures/generic-operator-workflows';
  const { modules } = parse(read(`../../../${project}/registry.yaml`));
  const file = `${project}/modules/record-notes/module.yaml`;
  const extension = parse(read(`../../../${file}`));
  assert.ok(configurationGuide.includes(file));
  assert.equal(modules[extension.id].version, extension.version);
  assert.ok(configurationGuide.includes(extension.extendRecordTypes.record.fields[0].id));
  const { accessProfiles } = parse(read('../../../products/breg/examples/facility/registry.yaml'));
  const [grant] = accessProfiles['operator-editor'].permissions.records;
  const moduleSection = configurationGuide.split('## Extend a Record type with a module')[1].split('## ')[0];
  assert.ok(moduleSection.includes('`operator-editor`'));
  assert.ok(moduleSection.includes('`' + grant.recordType + '`'));
  assert.ok(moduleSection.includes('writableFields') && moduleSection.includes('readableFields'));
  assert.ok(configurationGuide.includes('rstack breg project lock'));
  assert.ok(configurationGuide.includes('../../reference/breg-configuration/#server-module-configuration'));
});

test('the client tutorial ends the contacts run after the last request', () => {
  const { steps, errors } = readJourney(read('../src/content/docs/tutorials/query-breg-client.mdx'));
  assert.deepEqual(errors, []);
  const commands = steps.filter(({ kind }) => kind === 'run').flatMap(({ code }) => code.split('\n'));
  const stop = commands.indexOf('rstack dev stop');
  assert.ok(stop > commands.lastIndexOf('python read.py'));
  assert.ok(stop > commands.lastIndexOf('node read.mjs'));
  assert.equal(commands[stop - 1], 'cd ../contacts');
  assert.ok(!commands.some((command) => command.includes('--clean')));
});

test('resuming the registry refreshes both settings before returning to the client', () => {
  const tutorial = read('../src/content/docs/tutorials/query-breg-client.mdx');
  const resume = tutorial.split('Run <run-id> stopped')[1];
  assert.ok(resume.includes('](#set-the-registry-address-and-editor-file)'));
  assert.match(resume, /rstack dev start.*`REGISTRY_URL`.*`EDITOR_FILE`.*`contacts-app`/su);
});

test('the Action exercise runs shipped scenarios against the contacts project without editing or restarting it', () => {
  const { steps, errors } = readJourney(read('../src/content/docs/tutorials/change-a-registry-with-an-action.mdx'));
  assert.deepEqual(errors, []);
  const commands = steps.filter(({ kind }) => kind === 'run').flatMap(({ code }) => code.split('\n'));
  assert.ok(!steps.some(({ kind }) => ['edit', 'append', 'file'].includes(kind)));
  assert.doesNotMatch(commands.join('\n'), /dev (?:start|stop|token)\b/u);
  const { scenarios } = JSON.parse(read('../../../products/breg/examples/minimal/examples/scenarios.json'));
  const assignment = commands.indexOf('run_id="<run-id>"');
  assert.ok(assignment >= 0);
  for (const action of ['update-contact-email', 'register-contact']) {
    const example = scenarios.find(({ steps }) => steps.some((step) => step.action === action));
    assert.ok(commands.indexOf('rstack breg examples run ' + example.id + ' --run-id "$run_id"') > assignment);
  }
  assert.ok(commands.includes('rstack breg list contacts --as editor'));
});

test('the contacts walkthrough keeps every language through registration and the final read', () => {
  const tutorial = read('../src/content/docs/tutorials/query-breg-client.mdx');
  const languages = ['Python', 'Node.js', 'Rust'];
  const panels = [...tutorial.matchAll(/<Tabs syncKey="native-client">([\s\S]+?)<\/Tabs>/gu)];
  assert.ok(panels.length);
  for (const [, tabs] of panels) {
    const labels = [...tabs.matchAll(/<TabItem label="([^"]+)">/gu)].map(([, label]) => label);
    assert.deepEqual(labels, languages);
  }
  const rust = [...tutorial.matchAll(/<TabItem label="Rust">([\s\S]+?)<\/TabItem>/gu)]
    .map(([, body]) => body).join('\n');
  const operations = [...rust.matchAll(/cargo run -- (\w+)/gu)].map(([, op]) => op);
  assert.deepEqual(operations, ['read', 'add', 'read', 'change', 'change', 'register', 'read']);
  const program = read('../public/examples/breg-contacts.rs');
  assert.ok(rust.includes('examples/breg-contacts.rs'));
  for (const [, snippet] of rust.matchAll(/```rust\n([\s\S]+?)\n```/gu)) {
    const lines = (code) => code.split('\n').map((line) => line.trim()).join('\n');
    assert.ok(lines(program).includes(lines(snippet)), snippet);
  }
});

test('the Python and Node.js programs can read back the contact and exercise a refusal with its own program', () => {
  const { steps, errors } = readJourney(read('../src/content/docs/tutorials/query-breg-client.mdx'));
  assert.deepEqual(errors, []);
  for (const [tool, extension] of [['node', 'mjs'], ['python', 'py']]) {
    const runs = steps.filter(({ kind, code }) => kind === 'run' && code.startsWith(tool + ' '));
    const add = runs.findIndex(({ code }) => code === tool + ' add_contact.' + extension);
    const change = runs.findIndex(({ code }) => code.startsWith(tool + ' change_email.' + extension));
    assert.ok(add >= 0 && change > add);
    const readBack = ({ code }) => code === tool + ' read.' + extension;
    assert.ok(runs.slice(add + 1, change).some(readBack), tool + ' readback');
    const refusal = runs.find(({ code, exit }) => exit === 1 && code.startsWith(tool + ' change_email.' + extension));
    assert.ok(refusal, tool + ' refusal');
    assert.ok(runs.slice(runs.indexOf(refusal) + 1).some(readBack), tool + ' final readback');
  }
});

test('the registration programs stop at a blocked Proposal and print its reason and next step', (t) => {
  const { steps } = readJourney(read('../src/content/docs/tutorials/query-breg-client.mdx'));
  const blocked = {
    state: 'submitted',
    applicationStatus: { state: 'blocked', mode: 'automatic', reason: 'dependency-outage', recovery: 'retry' },
  };
  const directory = mkdtempSync(join(tmpdir(), 'register-program-'));
  t.after(() => rmSync(directory, { recursive: true }));
  writeFileSync(join(directory, 'registry.py'), `
import json
from types import SimpleNamespace
PROFILE = "editor"
def proposal(document): return SimpleNamespace(identifier="proposal-1", document=document)
contract = SimpleNamespace(select_action=lambda *args: None)
client = SimpleNamespace(
    start_proposal=lambda *args: proposal({"state": "draft"}),
    prepare_proposal=lambda *args: None,
    execute_proposal=lambda *args: proposal(json.loads('${JSON.stringify(blocked)}')),
)
`);
  writeFileSync(join(directory, 'registry.mjs'), `
const proposal = (document) => ({ identifier: 'proposal-1', documentJson: JSON.stringify(document) });
export const PROFILE = 'editor';
export const contract = { selectAction() {} };
export const client = {
  startProposal: async () => proposal({ state: 'draft' }),
  prepareProposal() {},
  executeProposal: async () => proposal(${JSON.stringify(blocked)}),
};
`);
  for (const [command, name] of [['python3', 'register.py'], [process.execPath, 'register.mjs']]) {
    const { text } = steps.find((step) => step.kind === 'file' && step.path === name);
    writeFileSync(join(directory, name), text);
    const result = spawnSync(command, [name], { cwd: directory, encoding: 'utf8' });
    assert.equal(result.status, 1, name);
    for (const word of ['proposal-1 is submitted', 'blocked', 'dependency-outage', 'retry']) {
      assert.ok(result.stderr.includes(word), `${name}: ${word}: ${result.stderr}`);
    }
  }
});

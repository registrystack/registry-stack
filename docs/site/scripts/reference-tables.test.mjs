import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import breg from '../src/data/generated/breg-configuration.json' with { type: 'json' };
import evidence from '../src/data/generated/evidence-configuration.json' with { type: 'json' };
import { expandReferenceEntry, expandReferenceTables } from '../src/lib/reference-tables.mjs';

const sources = {
  'breg-api': [{id: 'routes', columns: ['Method', 'Path'], rows: [['GET', '`/v1/records`']]}],
  'casework-api': [{id: 'problem-codes', columns: ['Code', 'Meaning'], rows: [['review.refused', 'A | B\nNext']]}],
  'breg-events': [{id: 'headers', columns: ['Header', 'Meaning'], rows: [['traceparent', 'Trace context']]}],
};

test('expands API and event components, including explicit source and attribute order', () => {
  const result = expandReferenceTables('<ApiReferenceTable id="routes" />\n<EventReferenceTable id="headers" />\n<ApiReferenceTable source="casework-api" id="problem-codes" />', sources);
  assert.match(result, /\| GET \| `\/v1\/records` \|/);
  assert.match(result, /\| traceparent \| Trace context \|/);
  assert.match(result, /A \\\| B<br>Next/);
  assert.doesNotMatch(result, /<(Api|Event)ReferenceTable/);
});

test('refuses unknown tables, sources, dynamic attributes and unsupported attributes', () => {
  for (const body of ['<ApiReferenceTable id="missing" />', '<ApiReferenceTable id="routes" source="unknown" />', '<EventReferenceTable id={table} />', '<ApiReferenceTable id="routes" extra="value" />']) {
    assert.throws(() => expandReferenceTables(body, sources), /reference table/);
  }
});

test('the Flow reference exposes real check commands to Markdown readers', () => {
  const body = readFileSync(new URL('../src/content/docs/reference/flow-configuration.mdx', import.meta.url), 'utf8');
  const rendered = expandReferenceTables(body, undefined, 'reference/flow-configuration');
  assert.match(rendered, /\| .+ \| `flow check <project>` \|/);
  assert.doesNotMatch(rendered, /ConfigurationFormatChecks/);
  assert.throws(() => expandReferenceTables('<ConfigurationFormatChecks product="breg" />', undefined, 'reference/flow-configuration'),
    /Invalid configuration format product/);
});

test('keeps fenced examples and unrelated MDX unchanged', () => {
  const body = '```mdx\n<ApiReferenceTable id="missing" />\n```\n<Other id="routes" />';
  assert.equal(expandReferenceTables(body, sources), body);
});

test('stored body expansion changes its digest while retaining normal MDX render metadata', () => {
  const entry = { id: 'reference/breg-api', digest: 'source', body: '<ApiReferenceTable id="routes" />', deferredRender: true, filePath: 'reference/breg-api.mdx' };
  let digested;
  const expanded = expandReferenceEntry(entry, (value) => { digested = value; return 'expanded'; });
  assert.equal(expanded.digest, 'expanded');
  assert.match(expanded.body, /\| Route \| Operation \|/);
  assert.equal(digested.sourceDigest, 'source');
  assert.equal(digested.body, expanded.body);
  assert.equal(expanded.filePath, entry.filePath);
  assert.equal(expanded.deferredRender, true);
  assert.equal(expandReferenceEntry(expanded, () => { throw new Error('unchanged body'); }), expanded);
});

const referenceBody = (id) => readFileSync(new URL(`../src/content/docs/${id}.mdx`, import.meta.url), 'utf8');

test('Evidence Markdown includes the selected configuration fields with conditional and runtime checks', () => {
  const id = 'reference/evidence-configuration';
  const { body } = expandReferenceEntry({ id, body: referenceBody(id) }, () => 'expanded');
  const selected = evidence.contracts.filter(({ id }) => !['oid4vci-runtime', 'oid4vp-runtime'].includes(id));
  assert.equal(body.includes('<Configuration'), false);
  assert.ok(body.includes('| Evidence project<br>`evidence.yaml` | `evidencectl check <project>` |'));
  assert.ok(body.includes('| Retained source OpenAPI description<br>`source.openapi.yaml` | None |'));
  assert.deepEqual([...body.matchAll(/^\| `([^`]+)` \|/gm)].map((match) => match[1]),
    selected.flatMap(({ fields }) => fields.map(({ key_path }) => key_path)));
  const bind = body.split('\n').find((line) => line.startsWith('| `listener.bind`'));
  assert.match(bind, /Numeric socket address/);
  assert.match(bind, /Runtime check/);
  assert.match(bind, /maxLength: 128/);
  assert.match(bind, /\\\|/);
  const url = body.split('\n').find((line) => line.startsWith('| `sourceConnections.*.endpoints[].baseUrl`'));
  assert.match(url, /where a rule elsewhere applies/);
});

test('BReg Markdown includes the main contracts and only the tools displayed on this page', () => {
  const id = 'reference/breg-configuration';
  const { body } = expandReferenceEntry({ id, body: referenceBody(id) }, () => 'expanded');
  const tools = ['journeys', 'schema-test-credentials', 'migration-descriptor', 'backup-binding', 'model-selection'];
  const selected = [...breg.contracts, ...breg.tools.filter(({ id }) => tools.includes(id))];
  assert.equal(body.includes('<Configuration'), false);
  assert.ok(body.includes('| Registry project<br>`registry.yaml` | `bregctl check <project>` |'));
  assert.deepEqual([...body.matchAll(/^\| `([^`]+)` \|/gm)].map((match) => match[1]),
    selected.flatMap(({ fields }) => fields.map(({ key_path }) => key_path)));
  assert.match(body.split('\n').find((line) => line.startsWith('| `accessProfiles`')), /Schema default.*`\{\}`/);
  assert.equal(body.includes('## `tests/journeys.yaml`'), false, 'compact tables keep the page heading');
});

test('unknown configuration selections fail visibly instead of publishing unrelated fields', () => {
  const entry = { id: 'reference/breg-configuration', body: '<ConfigurationReference contracts={reference.services} />' };
  assert.throws(() => expandReferenceEntry(entry, () => 'expanded'), /Unknown configuration reference/);
  assert.throws(() => expandReferenceEntry({ ...entry, body: '<ConfigurationFormatChecks product="evidence" />' }, () => 'expanded'),
    /configuration format/i);
});

test('Markdown omits BReg citizen service checks before their docset publishes them', (t) => {
  const previous = process.env.DOCS_DOCSET;
  t.after(() => {
    if (previous === undefined) delete process.env.DOCS_DOCSET;
    else process.env.DOCS_DOCSET = previous;
  });
  const id = 'reference/breg-configuration';
  const tag = "  <ConfigurationFormatChecks\n  product = 'breg'\n/>";
  for (const [docset, published] of [['v0.37.0', false], ['v0.38.0', true]]) {
    process.env.DOCS_DOCSET = docset;
    const { body } = expandReferenceEntry({ id, body: tag }, () => 'expanded');
    assert.match(body, /\| Format and files \| Check command \|/);
    assert.match(body, /bregctl check <project>/);
    for (const binary of ['breg-mcp', 'breg-review']) {
      assert.equal(body.includes(`${binary} --runtime-config <file> check`), published);
    }
  }
});

test('configuration selectors tolerate wrapping, quote style and attribute order', () => {
  const tag = `  <ConfigurationReference compact prefix="breg-tool"
  contracts = {reference.tools.filter((contract) => contract.id === "journeys",)}
  />`;
  const { body } = expandReferenceEntry({ id: 'reference/breg-configuration', body: tag }, () => 'expanded');
  assert.ok(body.startsWith('| Key path |'));
});

test('configuration expansion preserves fenced examples and other pages', () => {
  const tag = '<ConfigurationReference contracts={reference.contracts} prefix="server" />\n<ConfigurationFormatChecks product="breg" />';
  const unchanged = () => { throw new Error('changed unrelated body'); };
  for (const entry of [
    { id: 'reference/breg-configuration', body: `~~~mdx\n${tag}\n~~~` },
    { id: 'reference/other-configuration', body: tag },
  ]) assert.equal(expandReferenceEntry(entry, unchanged), entry);
});

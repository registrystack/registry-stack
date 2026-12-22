import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import remarkGfm from 'remark-gfm';
import remarkParse from 'remark-parse';
import { unified } from 'unified';
import events from '../src/data/generated/breg-events.json' with { type: 'json' };
import breg from '../src/data/generated/breg-configuration.json' with { type: 'json' };
import evidence from '../src/data/generated/evidence-configuration.json' with { type: 'json' };
import casework from '../src/data/generated/casework-configuration.json' with { type: 'json' };
import coordinator from '../src/data/generated/coordinator-configuration.json' with { type: 'json' };
import formats from '../src/data/generated/configuration-formats.json' with { type: 'json' };
import { eventConfiguration } from '../src/lib/breg-event-reference.mjs';
import { configurationFormatChecks } from '../src/lib/configuration-format-checks.mjs';
import { expandReferenceEntry, expandReferenceTables } from '../src/lib/reference-tables.mjs';

const sources = {
  'breg-api': [{id: 'routes', columns: ['Method', 'Path'], rows: [['GET', '`/v1/records`']]}],
  'casework-api': [{id: 'problem-codes', columns: ['Code', 'Meaning'], rows: [['review.refused', 'A | B\nNext']]}],
  'breg-events': [{id: 'headers', columns: ['Header', 'Meaning'], rows: [['traceparent', 'Trace context']]}],
};

const markdown = unified().use(remarkParse).use(remarkGfm);

test('expands API and event components, including explicit source and attribute order', () => {
  const result = expandReferenceTables('<ApiReferenceTable id="routes" />\n<EventReferenceTable id="headers" />\n<ApiReferenceTable source="casework-api" id="problem-codes" />', sources);
  assert.match(result, /\| GET \| `\/v1\/records` \|/);
  assert.match(result, /\| traceparent \| Trace context \|/);
  assert.match(result, /A \\\| B<br>Next/);
  assert.doesNotMatch(result, /<(Api|Event)ReferenceTable/);
  assert.deepEqual(markdown.parse(result).children.map(node => node.type), ['table', 'table', 'table']);
  assert.equal(expandReferenceTables(result, sources), result);
});

test('refuses unknown tables, sources, dynamic attributes and unsupported attributes', () => {
  for (const body of ['<ApiReferenceTable id="missing" />', '<ApiReferenceTable id="routes" source="unknown" />', '<EventReferenceTable id={table} />', '<ApiReferenceTable id="routes" extra="value" />']) {
    assert.throws(() => expandReferenceTables(body, sources), /reference table/);
  }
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

test('adjacent BReg event tables retain their own header and row count in GitHub Markdown', () => {
  const page = 'reference/breg-api';
  const groups = referenceBody(page).match(/(?:^<EventReferenceTable id="[^"]+" \/>\r?\n){2,}/gm);
  assert.ok(groups?.length);
  for (const group of groups) {
    const expected = [...group.matchAll(/id="([^"]+)"/g)].map(([, id]) => events.find(table => table.id === id));
    const result = expandReferenceTables(group, undefined, page);
    const actual = markdown.parse(result).children;
    assert.deepEqual(actual.map(node => node.type), expected.map(() => 'table'));
    assert.deepEqual(actual.map(table => table.children.length), expected.map(table => table.rows.length + 1));
    assert.deepEqual(actual.map(table => table.children[0].children.length), expected.map(table => table.columns.length));
    assert.equal(expandReferenceTables(result, undefined, page), result);
  }
});

function assertConfigurationRows(page, contracts) {
  const body = expandReferenceTables(referenceBody(page), undefined, page);
  assert.ok(!body.includes('<ConfigurationReference'), page);
  // These pages also contain hand-written tables and generated API tables.
  const tables = body.match(/^\| Key path \| Type \| Required \|[^\n]*\n(?:\|[^\n]*\n?)+/gm) ?? [];
  assert.deepEqual(tables.map(table => [...table.matchAll(/^\| `([^`]+)` \|/gm)].map(match => match[1])),
    contracts.map(contract => contract.fields.map(field => field.key_path)), page);
}

test('product reference Markdown includes all fields in contract order', () => {
  for (const product of ['documents', 'scheduling', 'coordinator', 'messaging', 'render']) {
    const file = new URL(`../src/data/generated/${product}-configuration.json`, import.meta.url);
    assertConfigurationRows(`reference/${product}-configuration`, JSON.parse(readFileSync(file, 'utf8')).contracts);
  }
});

test('each guide publishes only its selected runtime, authoring, service or event fields', () => {
  assertConfigurationRows('reference/casework-configuration', casework.contracts.filter(c => c.id === 'runtime'));
  assertConfigurationRows('configure/casework', casework.contracts.filter(c => ['project', 'fixture', 'holiday-set'].includes(c.id)));
  for (const service of ['oid4vci', 'oid4vp']) {
    assertConfigurationRows('configure/evidence-' + service, evidence.contracts.filter(c => c.id === service + '-runtime'));
  }
  assertConfigurationRows('configure/breg-mcp', breg.services.filter(c => ['mcp-runtime', 'review-runtime'].includes(c.id)));
  assertConfigurationRows('reference/breg-api', eventConfiguration(breg));
});

test('every published format check includes the same files and commands as the HTML component', () => {
  const checks = {
    'configure/run-a-project-with-rstack-dev': 'rstack',
    'configure/adapter': 'adapter',
    'configure/casework': 'casework',
    'configure/discovery': 'discovery',
    'operate/registry-render': 'render',
  };
  for (const product of ['breg', 'evidence', 'documents', 'scheduling', 'coordinator', 'messaging', 'render']) {
    checks[`reference/${product}-configuration`] = product;
  }
  for (const [page, product] of Object.entries(checks)) {
    const body = expandReferenceTables(referenceBody(page), undefined, page);
    const lines = body.match(/^\| Format and files \| Check command \|\n(?:\|[^\n]*\n?)+/m)?.[0].trimEnd().split('\n');
    const code = value => '`' + value + '`';
    assert.deepEqual(lines?.slice(2), configurationFormatChecks(product).map(({ title, files, check }) =>
      `| ${[title, ...files.map(code)].join('<br>')} | ${check ? code(check) : 'None'} |`), page);
  }
});

test('a page cannot substitute a different product or unsupported selector', () => {
  assert.throws(() => expandReferenceTables('<ConfigurationFormatChecks product="render" />', undefined, 'configure/adapter'),
    /configuration format/i);
  for (const selection of ['reference.contracts', 'reference.contracts.filter(run)', 'reference.services']) {
    assert.throws(() => expandReferenceTables(`<ConfigurationReference contracts={${selection}} />`, undefined, 'configure/casework'),
      /Unknown configuration reference/);
  }
});

test('Coordinator Markdown names every host operation with the same limits and recovery rules', () => {
  const page = 'reference/coordinator-configuration';
  const body = expandReferenceTables(referenceBody(page), undefined, page);
  const first = coordinator.operations[0];
  assert.ok(body.includes(`${first.maximum_call_attempts} attempts of ${first.attempt_timeout_seconds} seconds`));
  assert.doesNotMatch(body, /<CoordinatorOperationsTable|\{reference\.operations/);
  const rows = body.split('## Host operations')[1].split('\n').filter(line => line.startsWith('| `'));
  const code = value => '`' + value + '`';
  assert.deepEqual(rows, coordinator.operations.map(op =>
    `| ${code(op.id)} | ${op.product} | ${op.effect} | ${code(op.recovery)} | ${op.read_receipt ? 'Yes' : 'No'} | ${op.key_requirement} | ${op.completion ? code(op.completion) : 'None'} |`));
});

test('the configuration index respects both product and individual format publication gates', t => {
  const previous = process.env.DOCS_DOCSET;
  t.after(() => {
    if (previous === undefined) delete process.env.DOCS_DOCSET;
    else process.env.DOCS_DOCSET = previous;
  });
  const page = 'reference/configuration-files';
  for (const docset of ['v0.37.0', 'latest']) {
    process.env.DOCS_DOCSET = docset;
    const body = expandReferenceTables(referenceBody(page), undefined, page).split('## Formats by product')[1];
    assert.doesNotMatch(body, /<ConfigurationFormatsTable/);
    assert.equal(body.includes('### Document Store'), docset === 'latest');
    assert.equal(body.includes('breg-mcp --runtime-config'), docset === 'latest');
    assert.ok(body.includes('External format'));
    assert.ok(body.includes('products/manifest/schemas/metadata.schema.json'));
    assert.ok(body.includes('../../reference/breg-configuration/'));
    if (docset === 'latest') {
      assert.deepEqual([...body.matchAll(/^### (.+)$/gm)].map(match => match[1]), formats.products.map(product => product.title));
      assert.deepEqual([...body.matchAll(/^\| ([^|\n]+?)<br>/gm)].map(match => match[1]),
        formats.products.flatMap(product => product.formats.map(format => format.title)));
    }
  }
});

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

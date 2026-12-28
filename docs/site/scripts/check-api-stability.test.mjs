import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { parse } from 'yaml';

const read = (path) => readFileSync(new URL(path, import.meta.url), 'utf8');
const page = read('../src/content/docs/reference/api-stability.mdx');
const configFormats = parse(read('../../../products/platform/config-formats.yaml')).formats;
const coordinatorCatalog = JSON.parse(
  read('../../../products/coordinator/generated/operations/catalog.json'),
);

function visibleSection(heading) {
  const lines = page.split(/\r?\n/);
  const start = lines.indexOf(`## ${heading}`);
  assert.notEqual(start, -1, `missing "## ${heading}" section in reference/api-stability.mdx`);
  const next = lines.findIndex((line, i) => i > start && line.startsWith('## '));
  return lines
    .slice(start + 1, next === -1 ? lines.length : next)
    .join('\n')
    .replace(/\{\/\*[\s\S]*?\*\/\}/g, '');
}

function bulletItems(sectionText) {
  const items = [];
  let active = false;
  for (const line of sectionText.split('\n')) {
    if (line.startsWith('- ')) {
      items.push(line.slice(2));
      active = true;
    } else if (active && /^  +\S/.test(line)) {
      items[items.length - 1] += ` ${line.trim()}`;
    } else {
      active = false;
    }
  }
  return items;
}

const GROUPED_EXPERIMENTAL_LABELS = [
  ['scheduling/', 'Registry Scheduling'],
  ['messaging/', 'Registry Messaging'],
  ['render/', 'Registry Render'],
  ['adapter/', 'Registry Adapter'],
  ['flow/', 'Registry Flow'],
  ['breg/odrl-', '`bregctl generate odrl`'],
  ['platform/session-', '`registry-session`'],
];

const EXACT_EXPERIMENTAL_LABELS = {
  'breg/mcp-runtime': '`breg-mcp`',
  'breg/review-runtime': '`breg-review`',
  'coordinator/dependencies': '`dependencies.yaml`',
  'coordinator/pack': '`packs/*/pack.yaml`',
  'coordinator/service': '`packs/*/service.yaml`',
  'evidence/oid4vci-runtime': '`evidence-oid4vci`',
  'evidence/oid4vp-runtime': '`evidence-oid4vp`',
  'platform/mcp-runtime': '`registry-mcp`',
  'platform/connections': '`PlatformConnectionsConfig`',
  'platform/connections-check-report': '`PlatformConnectionsCheckReport`',
  'rstack/service': '`service.yaml`',
  'rstack/dev': '`dev.yaml`',
  'rstack/journeys': '`dev-journeys.yaml`',
  'rstack/access-report': '`RStackAccessReport`',
  'rstack/function-caller': '`RStackFunctionCaller`',
};

const COORDINATOR_CORE_PRODUCTS = new Set(['breg', 'casework', 'external-http', 'evaluation']);
const COORDINATOR_EXPERIMENTAL_PRODUCTS = new Set([
  'evidence',
  'messaging',
  'scheduling',
  'payments',
  'service-function',
]);

function experimentalLabel(id) {
  if (id in EXACT_EXPERIMENTAL_LABELS) return EXACT_EXPERIMENTAL_LABELS[id];
  return GROUPED_EXPERIMENTAL_LABELS.find(([prefix]) => id.startsWith(prefix))?.[1] ?? null;
}

test('every experimental config format in config-formats.yaml is named in Experimental surfaces', () => {
  const bulletText = bulletItems(visibleSection('Experimental surfaces')).join('\n');
  const experimental = configFormats.filter((entry) => entry.stability === 'experimental');
  assert.ok(experimental.length > 0, 'config-formats.yaml must declare experimental formats');

  const missing = [];
  for (const { id } of experimental) {
    const label = experimentalLabel(id);
    if (!label) missing.push(`${id} (unmapped experimental format)`);
    else if (!bulletText.includes(label)) missing.push(`${id} -> missing ${label}`);
  }
  assert.deepEqual(missing, [], `uncovered experimental formats:\n${missing.join('\n')}`);
});

test('Coordinator operations in catalog.json match the Experimental surfaces list by product', () => {
  // bulletItems folds nested bullets into their parent, joined by " - ".
  const coordinatorBullet = bulletItems(visibleSection('Experimental surfaces'))
    .flatMap((item) => item.split(' - '))
    .find((item) => item.startsWith('Coordinator operations'));
  assert.ok(coordinatorBullet, 'Experimental surfaces must include a Coordinator operations bullet');
  assert.doesNotMatch(coordinatorBullet, /are promised/);

  const expectedExperimental = [];
  const unknownProducts = [];
  for (const [opId, spec] of Object.entries(coordinatorCatalog)) {
    const product = spec?.host?.identity?.product;
    assert.ok(product, `${opId} is missing host.identity.product in catalog.json`);
    if (COORDINATOR_EXPERIMENTAL_PRODUCTS.has(product)) expectedExperimental.push(opId);
    else if (!COORDINATOR_CORE_PRODUCTS.has(product)) {
      unknownProducts.push(`${opId} (${product})`);
    }
  }
  assert.deepEqual(
    unknownProducts,
    [],
    `unclassified Coordinator operation products:\n${unknownProducts.join('\n')}`,
  );

  const listed = [...coordinatorBullet.matchAll(/`([a-z]+\.[a-z0-9-]+\/v\d+)`/g)].map((m) => m[1]);
  // A group such as "all 10 `scheduling.*` operations" names every catalog operation
  // with that prefix, and its count must match the catalog.
  for (const [, count, prefix] of coordinatorBullet.matchAll(/all (\d+) `([a-z]+)\.\*` operations/g)) {
    const group = Object.keys(coordinatorCatalog).filter((opId) => opId.startsWith(`${prefix}.`));
    assert.equal(group.length, Number(count), `"all ${count} ${prefix}.*" must match the catalog`);
    listed.push(...group);
  }
  assert.equal(new Set(listed).size, listed.length, 'Coordinator experimental operations must not repeat');
  assert.deepEqual(listed.sort(), expectedExperimental.sort());
});

test('1.0 covers six products including Flow, whose current interfaces remain experimental', () => {
  const promised = visibleSection('Promised products');
  const rows = [...promised.matchAll(/^\| ([^|]+?) \|/gm)].slice(2);
  assert.deepEqual(rows.map((row) => row[1]).sort(), [
    'Base Registry Engine',
    'Registry Casework',
    'Registry Discovery',
    'Registry Evidence',
    'Registry Flow',
    'Registry Manifest',
  ]);
  assert.match(promised, /Flow[^.\n]*undecided/);
  const flow = visibleSection('Experimental surfaces').split('\n').find((line) => line.includes('Registry Flow'));
  assert.match(flow, /configuration formats.*HTTP API.*clients/);
});

test('Coordinator users get pre-1.0 removal and upgrade guidance', () => {
  const coordinator = visibleSection('If you run Registry Coordinator');
  assert.match(coordinator, /remove Registry Coordinator before 1\.0/);
  assert.match(coordinator, /start\/flow\/#moving-from-coordinator/);
  assert.match(coordinator, /upgrade-and-retire\/#protect-open-coordinator-cases-before-upgrading/);
});

test('preserves Document Store Beta status and unpromised format boundaries', () => {
  const experimentalBullets = bulletItems(visibleSection('Experimental surfaces')).join('\n');
  assert.match(experimentalBullets, /Registry Document Store \(Beta from `v0\.57\.0`\)/);

  const leakedUnpromised = configFormats
    .filter((entry) => entry.stability === 'unpromised' && entry.product !== 'documents')
    .map((entry) => entry.current?.kind)
    .filter((kind) => kind && kind !== 'none' && experimentalBullets.includes(kind));
  assert.deepEqual(leakedUnpromised, [], 'internal unpromised formats must not be listed as experimental');
});

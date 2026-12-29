import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { parse } from 'yaml';

const read = (path) => readFileSync(new URL(path, import.meta.url), 'utf8');
const page = read('../src/content/docs/reference/api-stability.mdx');
const configFormats = parse(read('../../../products/platform/config-formats.yaml')).formats;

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
  ['booking/', 'Registry Booking'],
  ['notifications/', 'Registry Notifications'],
  ['document-generation/', 'Registry Document Generation'],
  ['adapter/', 'Registry Adapter'],
  ['flow/', 'Registry Flow'],
  ['breg/odrl-', '`bregctl generate odrl`'],
  ['platform/session-', '`registry-session`'],
];

const EXACT_EXPERIMENTAL_LABELS = {
  'breg/mcp-runtime': '`breg-mcp`',
  'breg/review-runtime': '`breg-review`',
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

test('retired Coordinator users can find their installation instructions', () => {
  const coordinator = visibleSection('Existing Coordinator installations');
  assert.match(coordinator, /outside the 1\.0 promise/);
  assert.ok(coordinator.includes('start/flow/#existing-coordinator-cases'));
  assert.ok(coordinator.includes('upgrade-and-retire/#protect-open-coordinator-cases-before-upgrading'));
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

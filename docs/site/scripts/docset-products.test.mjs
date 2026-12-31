// Guards the docset product gate: a product that a docset does not name in
// src/data/docsets.yaml publishes no page, CLI reference, navigation seat, or
// shared-page region in that docset's build.

import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { test } from 'node:test';

import { parse } from 'yaml';

import {
  PRODUCT_PAGES,
  isEntryGatedOut,
  omittedCliBinaries,
  productRoutes,
  remarkDocsetProducts,
  resolveDocsetProductRegions,
  selectedDocset,
} from '../src/lib/docset-products.mjs';
import {
  releaseLabelErrors,
  releaseProductVersion,
  UNRELEASED_PRODUCT_VERSION,
} from './docset-release-products.mjs';

const siteRoot = resolve(import.meta.dirname, '..');
const docsRoot = resolve(siteRoot, 'src/content/docs');
const withNotifications = { products: { 'registry-notifications': { ref: 'HEAD' } } };
const withoutNotifications = { products: { 'registry-casework': { ref: 'HEAD' } } };
const withBregServices = { products: { 'registry-breg-services': { ref: 'HEAD' } } };
const withoutBregServices = withoutNotifications;
const withCoordinator = { products: { 'registry-coordinator': { ref: 'HEAD' } } };
const withoutCoordinator = withoutNotifications;
const withDocuments = { products: { 'registry-documents': { ref: 'HEAD' } } };
const withoutDocuments = withoutNotifications;
const withAdapter = { products: { 'registry-adapter': { ref: 'HEAD' } } };
const withoutAdapter = withoutNotifications;
const withBookingAndDocumentGeneration = {
  products: { 'registry-booking': { ref: 'HEAD' }, 'registry-document-generation': { ref: 'HEAD' } },
};
const withoutBookingAndDocumentGeneration = withoutNotifications;

// Registry Messaging and the citizen services, then breg-mcp and breg-review,
// first ship in v0.38.0
// (release_roster.MESSAGING_FIRST_RELEASE and BREG_SERVICES_FIRST_RELEASE).
// The prepared release docset copies the current docset's products, so the
// latest docset names them, and no docset archived before v0.38.0 does.
test('the latest docset publishes Registry Notifications and the BReg citizen services', () => {
  const manifest = parse(readFileSync(resolve(siteRoot, 'src/data/docsets.yaml'), 'utf8'));
  const latest = manifest.docsets.find((docset) => docset.id === 'latest');
  assert.ok(latest, 'docsets.yaml must declare the latest docset');
  for (const product of ['registry-notifications', 'registry-breg-services']) {
    assert.deepEqual(
      latest.products?.[product],
      { version: 'main source (unreleased)', ref: 'HEAD' },
      product,
    );
  }
  assert.equal(selectedDocset(manifest, { DOCS_DOCSET: 'latest' }), latest);
  assert.equal(selectedDocset(manifest, {}).id, manifest.current);
  assert.throws(() => selectedDocset(manifest, { DOCS_DOCSET: 'missing' }), /"missing" not found/);
});

test('the development docset replaces Coordinator with source-only Flow', () => {
  const manifest = parse(readFileSync(resolve(siteRoot, 'src/data/docsets.yaml'), 'utf8'));
  const latest = selectedDocset(manifest, {});
  assert.deepEqual(latest.products['registry-flow'], { version: UNRELEASED_PRODUCT_VERSION, ref: 'HEAD' });
  assert.equal(latest.products['registry-coordinator'], undefined);
  assert.equal(releaseProductVersion('registry-flow', 'v9.0.0', { artifacts: {} }, releaseArtifacts),
    UNRELEASED_PRODUCT_VERSION);
  const archive = selectedDocset(manifest, { DOCS_DOCSET: 'v0.62.0' });
  for (const [docset, hasFlow] of [[latest, true], [archive, false]]) {
    for (const id of ['start/flow', 'configure/flow', 'operate/flow', 'reference/flow-configuration', 'security/flow']) {
      assert.equal(isEntryGatedOut(id, docset), !hasFlow, id);
    }
    for (const id of [...PRODUCT_PAGES['registry-coordinator'], 'reference/cli/coordinatorctl/start']) {
      assert.equal(isEntryGatedOut(id, docset), hasFlow, id);
    }
  }
});

// The Document Store ships its binaries from v0.57.0. The latest docset
// publishes it from main source, and no docset archived before v0.57.0
// names it.
test('the latest docset publishes the Document Store and no earlier archive does', () => {
  const manifest = parse(readFileSync(resolve(siteRoot, 'src/data/docsets.yaml'), 'utf8'));
  const latest = manifest.docsets.find((docset) => docset.id === 'latest');
  assert.deepEqual(
    latest.products?.['registry-documents'],
    { version: 'main source (unreleased)', ref: 'HEAD' },
  );
  const earlier = manifest.docsets.filter((docset) => {
    const match = /^v0\.(\d+)\.\d+$/.exec(docset.id);
    return match !== null && Number(match[1]) < 57;
  });
  assert.ok(earlier.length > 0, 'docsets.yaml must keep archived docsets');
  for (const docset of earlier) {
    assert.equal(docset.products?.['registry-documents'], undefined, docset.id);
  }
});

// The Registry Adapter ships from v0.46.0 (adapter, adapterctl,
// adapter-installer), but docsets archived through v0.46.0 are locked as
// published without its pages. The latest docset publishes it from main source.
test('the latest docset publishes the Registry Adapter and no locked archive does', () => {
  const manifest = parse(readFileSync(resolve(siteRoot, 'src/data/docsets.yaml'), 'utf8'));
  const latest = manifest.docsets.find((docset) => docset.id === 'latest');
  assert.deepEqual(
    latest.products?.['registry-adapter'],
    { version: 'main source (unreleased)', ref: 'HEAD' },
  );
  assert.equal(isEntryGatedOut('security/adapter', latest), false);
  const locked = manifest.docsets.filter((docset) => {
    const match = /^v0\.(\d+)\.\d+$/.exec(docset.id);
    return match !== null && Number(match[1]) <= 46;
  });
  assert.ok(locked.length > 0, 'docsets.yaml must keep archived docsets');
  for (const docset of locked) {
    assert.equal(docset.products?.['registry-adapter'], undefined, docset.id);
    assert.equal(isEntryGatedOut('security/adapter', docset), true, docset.id);
  }
});

test('no docset archived before v0.41.0 publishes Registry Coordinator', () => {
  const manifest = parse(readFileSync(resolve(siteRoot, 'src/data/docsets.yaml'), 'utf8'));
  const earlier = manifest.docsets.filter((docset) => {
    const match = /^v0\.(\d+)\.\d+$/.exec(docset.id);
    return match !== null && Number(match[1]) < 41;
  });
  assert.ok(earlier.length > 0, 'docsets.yaml must keep archived docsets');
  for (const docset of earlier) {
    assert.equal(docset.products?.['registry-coordinator'], undefined, docset.id);
  }
});

const repoRoot = resolve(siteRoot, '../..');

function loadReleaseManifests() {
  const manifests = new Map();
  const directory = resolve(repoRoot, 'release/manifests');
  for (const name of readdirSync(directory)) {
    if (!/^registry-stack-.+\.yaml$/.test(name)) continue;
    const manifest = parse(readFileSync(resolve(directory, name), 'utf8'));
    if (manifest?.stack?.source_tag) manifests.set(manifest.stack.source_tag, manifest);
  }
  return manifests;
}

const releaseArtifacts = parse(readFileSync(resolve(siteRoot, 'src/data/docset-release-artifacts.yaml'), 'utf8'));

// Release preparation labels a product the selected manifest does not ship
// `main source (unreleased)`, as the latest docset does. Docsets archived
// before applies_from are frozen as published.
test('no archived docset labels a product with a release version its manifest does not ship', () => {
  const docsets = parse(readFileSync(resolve(siteRoot, 'src/data/docsets.yaml'), 'utf8'));
  assert.deepEqual(releaseLabelErrors({ docsets, manifests: loadReleaseManifests(), releaseArtifacts }), []);
});

test('the release label check refuses a release version for an unshipped product', () => {
  const ref = 'a'.repeat(40);
  const manifests = new Map([['v9.0.0', {
    stack: { version: '9.0.0', source_tag: 'v9.0.0', source_ref: ref },
    artifacts: { 'registry-docs': '9.0.0' },
    external: {},
  }]]);
  const docset = (coordinator) => ({ docsets: [{
    id: 'v9.0.0', status: 'archived', availability: 'released',
    products: { 'registry-stack': { version: 'v9.0.0', ref }, 'registry-coordinator': { version: coordinator, ref } },
  }] });
  assert.deepEqual(releaseLabelErrors({ docsets: docset(UNRELEASED_PRODUCT_VERSION), manifests, releaseArtifacts }), []);
  assert.deepEqual(releaseLabelErrors({ docsets: docset('v9.0.0'), manifests, releaseArtifacts }), [
    "docset v9.0.0 labels registry-coordinator 'v9.0.0' but release manifest v9.0.0 ships no coordinator artifact; label it 'main source (unreleased)'",
  ]);
  const unmapped = docset(UNRELEASED_PRODUCT_VERSION);
  unmapped.docsets[0].products['registry-unknown'] = { version: 'v9.0.0', ref };
  assert.deepEqual(releaseLabelErrors({ docsets: unmapped, manifests, releaseArtifacts }), [
    'docset v9.0.0 product registry-unknown names no release artifact in docset-release-artifacts.yaml',
  ]);
});

test('a shipped product label comes from its manifest artifact version', () => {
  const artifacts = { products: { 'registry-discovery': 'discovery' } };
  const manifest = { artifacts: { discovery: '1.4.2' } };

  assert.equal(
    releaseProductVersion('registry-discovery', 'v2.0.0', manifest, artifacts),
    'v1.4.2',
  );
});

test('the citizen services take the artifact name their release ships', () => {
  const label = (version, artifact) => releaseProductVersion('registry-breg-services', `v${version}`,
    { artifacts: { [artifact]: version } }, releaseArtifacts);

  assert.equal(label('0.62.0', 'breg-mcp'), 'v0.62.0');
  assert.equal(label('0.63.0', 'registry-mcp'), 'v0.63.0');
  assert.equal(label('1.0.0', 'registry-mcp'), 'v1.0.0');
  assert.equal(label('0.62.0', 'registry-mcp'), UNRELEASED_PRODUCT_VERSION);
  assert.equal(label('0.63.0', 'breg-mcp'), UNRELEASED_PRODUCT_VERSION);
});

test('an unreadable rename release stops the label check', () => {
  const artifacts = { products: { example: 'old' }, renamed: { next: { example: 'new' } } };
  assert.throws(() => releaseProductVersion('example', 'v9.0.0', { artifacts: {} }, artifacts),
    /renamed must map release tags to products/);
});

test('the release label check leaves docsets before applies_from as published', () => {
  const ref = 'a'.repeat(40);
  const manifests = new Map([['v0.42.0', {
    stack: { version: '0.42.0', source_tag: 'v0.42.0', source_ref: ref },
    artifacts: { 'registry-docs': '0.42.0' },
    external: {},
  }]]);
  const docsets = { docsets: [{
    id: 'v0.42.0', status: 'archived', availability: 'released',
    products: { 'registry-coordinator': { version: 'v0.42.0', ref } },
  }] };
  assert.equal(releaseArtifacts.applies_from, 'v0.43.0');
  assert.deepEqual(releaseLabelErrors({ docsets, manifests, releaseArtifacts }), []);
});

// Registry Scheduling and Registry Render first ship in v0.33.0.
test('no docset archived before v0.33.0 publishes Registry Scheduling or Registry Render', () => {
  const manifest = parse(readFileSync(resolve(siteRoot, 'src/data/docsets.yaml'), 'utf8'));
  const earlier = manifest.docsets.filter((docset) => {
    const match = /^v0\.(\d+)\.\d+$/.exec(docset.id);
    return match !== null && Number(match[1]) < 33;
  });
  assert.ok(earlier.length > 0, 'docsets.yaml must keep archived docsets');
  for (const docset of earlier) {
    assert.equal(docset.products?.['registry-scheduling'], undefined, docset.id);
    assert.equal(docset.products?.['registry-render'], undefined, docset.id);
  }
});

test('no docset archived before v0.38.0 publishes Registry Messaging or the BReg citizen services', () => {
  const manifest = parse(readFileSync(resolve(siteRoot, 'src/data/docsets.yaml'), 'utf8'));
  const earlier = manifest.docsets.filter((docset) => {
    const match = /^v0\.(\d+)\.\d+$/.exec(docset.id);
    return match !== null && Number(match[1]) < 38;
  });
  assert.ok(earlier.length > 0, 'docsets.yaml must keep archived docsets');
  for (const docset of earlier) {
    assert.equal(docset.products?.['registry-messaging'], undefined, docset.id);
    assert.equal(docset.products?.['registry-breg-services'], undefined, docset.id);
  }
});

test('every gated page exists and maps to its route', () => {
  const current = selectedDocset(parse(readFileSync(resolve(siteRoot, 'src/data/docsets.yaml'), 'utf8')), {});
  for (const id of Object.values(PRODUCT_PAGES).flat()) {
    if (isEntryGatedOut(id, current)) continue;
    const candidates = ['.md', '.mdx'].map((extension) => resolve(docsRoot, `${id}${extension}`));
    assert.ok(
      candidates.some((path) => {
        try {
          readFileSync(path);
          return true;
        } catch {
          return false;
        }
      }),
      `gated page ${id} has no source; keep PRODUCT_PAGES in step with the content tree`,
    );
  }
  assert.deepEqual(productRoutes('registry-notifications'), [
    '/start/notifications/',
    '/tutorials/first-notifications/',
    '/configure/notifications/',
    '/operate/notifications/',
    '/reference/notifications-configuration/',
    '/reference/apis/registry-notifications/',
    '/security/notifications/',
  ]);
  assert.deepEqual(productRoutes('registry-breg-services'), ['/configure/citizen-chat-assistant/']);
  assert.deepEqual(productRoutes('registry-booking'), [
    '/start/booking/',
    '/tutorials/first-booking/',
    '/configure/booking/',
    '/operate/booking/',
    '/reference/booking-configuration/',
    '/reference/booking-task-grants/',
    '/reference/apis/registry-booking/',
    '/security/booking/',
  ]);
  assert.deepEqual(productRoutes('registry-document-generation'), [
    '/start/registry-document-generation/',
    '/tutorials/first-document-generation/',
    '/operate/registry-document-generation/',
    '/reference/document-generation-configuration/',
    '/reference/document-generation-payload/',
    '/security/document-generation/',
  ]);
  assert.deepEqual(productRoutes('registry-coordinator'), [
    '/start/coordinator/',
    '/tutorials/review-an-application-and-send-a-notice/',
    '/configure/coordinator/',
    '/operate/coordinator/',
    '/reference/coordinator-configuration/',
    '/reference/apis/registry-coordinator/',
    '/security/coordinator/',
  ]);
  assert.deepEqual(productRoutes('registry-documents'), [
    '/start/documents/',
    '/tutorials/first-documents/',
    '/operate/documents/',
    '/reference/documents-configuration/',
    '/reference/apis/registry-documents/',
    '/security/documents/',
  ]);
  assert.deepEqual(productRoutes('registry-adapter'), [
    '/configure/adapter/',
    '/configure/adapter-routes/',
    '/configure/adapter-consultation/',
    '/configure/adapter-jobs/',
    '/configure/adapter-ingestion-jobs/',
    '/configure/adapter-packs/',
    '/operate/adapter/',
    '/reference/adapter-effective-contract/',
    '/security/adapter/',
  ]);
  assert.deepEqual(productRoutes('registry-unknown'), []);
});

test('drops a gated product\'s pages and CLI references from the docs collection', () => {
  for (const id of [
    ...PRODUCT_PAGES['registry-notifications'],
    'reference/cli/notifications',
    'reference/cli/notifications/serve',
    'reference/cli/notificationsctl',
    'reference/cli/notificationsctl/migrate',
  ]) {
    assert.equal(isEntryGatedOut(id, withoutNotifications), true, id);
    assert.equal(isEntryGatedOut(id, withNotifications), false, id);
  }
  for (const id of [
    'index',
    'reference/client-api',
    'reference/cli',
    'reference/cli/breg',
    'reference/cli/notificationsx',
    'start/casework',
  ]) {
    assert.equal(isEntryGatedOut(id, withoutNotifications), false, id);
  }
  assert.deepEqual(omittedCliBinaries(withoutNotifications), [
    'confirmation', 'booking', 'bookingctl', 'registry-document-generation',
    'notifications', 'notificationsctl', 'coordinator', 'coordinatorctl', 'flow', 'documents', 'documentsctl',
    'adapter', 'adapter-job', 'adapterctl', 'registry-transform',
  ]);
  assert.deepEqual(omittedCliBinaries(withNotifications), [
    'confirmation', 'booking', 'bookingctl', 'registry-document-generation', 'coordinator', 'coordinatorctl', 'flow', 'documents', 'documentsctl',
    'adapter', 'adapter-job', 'adapterctl', 'registry-transform',
  ]);
});

test('drops Registry Booking\'s and Registry Document Generation\'s pages and CLI references from the docs collection', () => {
  for (const id of [
    ...PRODUCT_PAGES['registry-booking'],
    ...PRODUCT_PAGES['registry-document-generation'],
    'reference/cli/booking',
    'reference/cli/booking/serve',
    'reference/cli/bookingctl',
    'reference/cli/bookingctl/package',
    'reference/cli/registry-document-generation',
    'reference/cli/registry-document-generation/render',
  ]) {
    assert.equal(isEntryGatedOut(id, withoutBookingAndDocumentGeneration), true, id);
    assert.equal(isEntryGatedOut(id, withBookingAndDocumentGeneration), false, id);
  }
  for (const id of ['index', 'reference/apis', 'reference/cli/bookingx', 'start/casework']) {
    assert.equal(isEntryGatedOut(id, withoutBookingAndDocumentGeneration), false, id);
  }
  assert.deepEqual(omittedCliBinaries(withBookingAndDocumentGeneration), [
    'confirmation', 'notifications', 'notificationsctl', 'coordinator', 'coordinatorctl', 'flow', 'documents', 'documentsctl',
    'adapter', 'adapter-job', 'adapterctl', 'registry-transform',
  ]);
});

test('drops the citizen services\' pages and CLI references from the docs collection', () => {
  for (const id of [
    ...PRODUCT_PAGES['registry-breg-services'],
    'reference/cli/confirmation',
    'reference/cli/confirmation/check',
  ]) {
    assert.equal(isEntryGatedOut(id, withoutBregServices), true, id);
    assert.equal(isEntryGatedOut(id, withBregServices), false, id);
  }
  for (const id of [
    'configure/breg',
    'operate/breg',
    'reference/cli/breg',
    'reference/cli/breg/serve',
    'reference/cli/bregctl',
  ]) {
    assert.equal(isEntryGatedOut(id, withoutBregServices), false, id);
  }
  assert.deepEqual(omittedCliBinaries(withBregServices), [
    'booking', 'bookingctl', 'registry-document-generation', 'notifications', 'notificationsctl', 'coordinator', 'coordinatorctl', 'flow', 'documents', 'documentsctl',
    'adapter', 'adapter-job', 'adapterctl', 'registry-transform',
  ]);
});

test('drops Registry Coordinator\'s pages and CLI references from the docs collection', () => {
  for (const id of [
    ...PRODUCT_PAGES['registry-coordinator'],
    'reference/cli/coordinator',
    'reference/cli/coordinatorctl',
    'reference/cli/coordinatorctl/start',
  ]) {
    assert.equal(isEntryGatedOut(id, withoutCoordinator), true, id);
    assert.equal(isEntryGatedOut(id, withCoordinator), false, id);
  }
  for (const id of ['index', 'reference/apis', 'reference/configuration-files', 'reference/cli/coordinatorx']) {
    assert.equal(isEntryGatedOut(id, withoutCoordinator), false, id);
  }
  assert.deepEqual(omittedCliBinaries(withCoordinator), [
    'confirmation', 'booking', 'bookingctl', 'registry-document-generation', 'notifications', 'notificationsctl',
    'flow', 'documents', 'documentsctl', 'adapter', 'adapter-job', 'adapterctl', 'registry-transform',
  ]);
});

test('drops the Registry Adapter\'s pages and CLI references from the docs collection', () => {
  for (const id of [
    ...PRODUCT_PAGES['registry-adapter'],
    'reference/cli/adapter',
    'reference/cli/adapter/serve',
    'reference/cli/adapterctl',
    'reference/cli/adapterctl/check',
    'reference/cli/registry-transform',
    'reference/cli/registry-transform/run',
  ]) {
    assert.equal(isEntryGatedOut(id, withoutAdapter), true, id);
    assert.equal(isEntryGatedOut(id, withAdapter), false, id);
  }
  for (const id of [
    'index',
    'reference/cli',
    'reference/configuration-files',
    'reference/cli/adapterx',
    'reference/evidence-request-adapter-api',
  ]) {
    assert.equal(isEntryGatedOut(id, withoutAdapter), false, id);
  }
  assert.ok(!omittedCliBinaries(withAdapter).includes('adapterctl'));
});

test('drops the Document Store\'s pages and CLI references from the docs collection', () => {
  for (const id of [
    ...PRODUCT_PAGES['registry-documents'],
    'reference/cli/documents',
    'reference/cli/documentsctl',
    'reference/cli/documentsctl/package',
  ]) {
    assert.equal(isEntryGatedOut(id, withoutDocuments), true, id);
    assert.equal(isEntryGatedOut(id, withDocuments), false, id);
  }
  for (const id of ['index', 'reference/apis', 'reference/glossary', 'reference/cli/documentsx']) {
    assert.equal(isEntryGatedOut(id, withoutDocuments), false, id);
  }
});

function region(type, children, { absent = false, product = 'registry-notifications' } = {}) {
  const attributes = [{ type: 'mdxJsxAttribute', name: 'product', value: product }];
  if (absent) attributes.push({ type: 'mdxJsxAttribute', name: 'absent', value: null });
  return { type, name: 'DocsetProduct', attributes, children };
}

const text = (value) => ({ type: 'text', value });

function tree() {
  return {
    type: 'root',
    children: [
      { type: 'heading', depth: 2, children: [text('Kept')] },
      region('mdxJsxFlowElement', [
        { type: 'heading', depth: 2, children: [text('Registry Notifications')] },
        { type: 'paragraph', children: [text('notifications migrate')] },
      ]),
      region('mdxJsxFlowElement', [{ type: 'paragraph', children: [text('without notifications')] }], {
        absent: true,
      }),
      {
        type: 'paragraph',
        children: [
          text('five '),
          region('mdxJsxTextElement', [text('and notifications ')]),
          region('mdxJsxTextElement', [text('only ')], { absent: true }),
          text('end'),
        ],
      },
    ],
  };
}

test('the remark plugin removes a gated region, headings included, and unwraps a kept one', () => {
  const absentTree = tree();
  remarkDocsetProducts(withoutNotifications)()(absentTree);
  assert.deepEqual(absentTree, {
    type: 'root',
    children: [
      { type: 'heading', depth: 2, children: [text('Kept')] },
      { type: 'paragraph', children: [text('without notifications')] },
      { type: 'paragraph', children: [text('five '), text('only '), text('end')] },
    ],
  });

  const presentTree = tree();
  remarkDocsetProducts(withNotifications)()(presentTree);
  assert.deepEqual(presentTree, {
    type: 'root',
    children: [
      { type: 'heading', depth: 2, children: [text('Kept')] },
      { type: 'heading', depth: 2, children: [text('Registry Notifications')] },
      { type: 'paragraph', children: [text('notifications migrate')] },
      { type: 'paragraph', children: [text('five '), text('and notifications '), text('end')] },
    ],
  });
});

test('the remark plugin resolves nested regions and leaves other JSX alone', () => {
  const card = { type: 'mdxJsxFlowElement', name: 'Card', attributes: [], children: [] };
  const root = {
    type: 'root',
    children: [
      card,
      region('mdxJsxFlowElement', [
        region('mdxJsxFlowElement', [{ type: 'paragraph', children: [text('inner')] }], { absent: true }),
        { type: 'paragraph', children: [text('outer')] },
      ]),
    ],
  };
  remarkDocsetProducts(withNotifications)()(root);
  assert.deepEqual(root.children, [card, { type: 'paragraph', children: [text('outer')] }]);
});

test('the remark plugin rejects a region it cannot resolve', () => {
  const unknownAttribute = region('mdxJsxFlowElement', []);
  unknownAttribute.attributes.push({ type: 'mdxJsxAttribute', name: 'when', value: 'x' });
  const expressionProduct = region('mdxJsxFlowElement', []);
  expressionProduct.attributes[0].value = { type: 'mdxJsxAttributeValueExpression', value: 'p' };
  const missingProduct = { type: 'mdxJsxFlowElement', name: 'DocsetProduct', attributes: [], children: [] };
  for (const [node, message] of [
    [unknownAttribute, /accepts only product and absent/],
    [expressionProduct, /literal product/],
    [missingProduct, /literal product/],
  ]) {
    assert.throws(
      () => remarkDocsetProducts(withNotifications)()({ type: 'root', children: [node] }),
      message,
    );
  }
});

test('the Markdown twin resolves regions the way the rendered page does', () => {
  const body = [
    'Holds <DocsetProduct product="registry-notifications" absent>five</DocsetProduct><DocsetProduct product="registry-notifications">six</DocsetProduct> namespaces.',
    '',
    '<DocsetProduct product="registry-notifications">',
    '',
    '## Registry Notifications',
    '',
    '</DocsetProduct>',
    '',
  ].join('\n');
  assert.equal(resolveDocsetProductRegions(body, withoutNotifications), 'Holds five namespaces.\n\n\n');
  assert.equal(
    resolveDocsetProductRegions(body, withNotifications),
    'Holds six namespaces.\n\n\n\n## Registry Notifications\n\n\n',
  );
});

// Shared pages keep their Notifications text for the activation change, so every
// mention must sit inside a region the gate removes.
for (const page of ['index.mdx', 'reference/client-api.mdx', 'reference/configuration-files.mdx']) {
  test(`${page} mentions Registry Notifications only inside DocsetProduct regions`, () => {
    const source = readFileSync(resolve(docsRoot, page), 'utf8');
    assert.match(source, /<DocsetProduct product="registry-notifications">/);
    const resolved = resolveDocsetProductRegions(source, withoutNotifications);
    assert.doesNotMatch(resolved, /DocsetProduct/, 'every region must be closed and unnested');
    assert.doesNotMatch(resolved, /notifications/i);
    assert.doesNotMatch(resolveDocsetProductRegions(source, withNotifications), /DocsetProduct/);
  });
}

// The same rule for the Base Registry Engine citizen services: a docset that
// does not publish them keeps no link to their pages and no description of them.
for (const page of [
  'configure/breg.mdx',
  'reference/environment-variables.mdx',
  'reference/configuration-files.mdx',
]) {
  test(`${page} mentions the citizen services only inside DocsetProduct regions`, () => {
    const source = readFileSync(resolve(docsRoot, page), 'utf8');
    // Native authoring no longer describes the separately deployed citizen services.
    if (page !== 'configure/breg.mdx') {
      assert.match(source, /<DocsetProduct product="registry-breg-services">/);
    }
    const resolved = resolveDocsetProductRegions(source, withoutBregServices);
    assert.doesNotMatch(resolved, /DocsetProduct/, 'every region must be closed and unnested');
    assert.doesNotMatch(resolved, /registry-mcp|`confirmation`|CONFIRMATION_LOG|first-citizen-mcp|citizen chat assistant|citizen gateway|review page/i);
    assert.doesNotMatch(resolveDocsetProductRegions(source, withBregServices), /DocsetProduct/);
  });
}

// A docset that does not publish the Document Store keeps no link to its
// pages and no description of it on the shared pages.
for (const page of ['index.mdx', 'reference/index.mdx', 'reference/client-api.mdx', 'reference/configuration-files.mdx']) {
  test(`${page} mentions the Document Store only inside DocsetProduct regions`, () => {
    const source = readFileSync(resolve(docsRoot, page), 'utf8');
    assert.match(source, /<DocsetProduct product="registry-documents">/);
    const resolved = resolveDocsetProductRegions(source, withoutDocuments);
    assert.doesNotMatch(resolved, /DocsetProduct product="registry-documents"/, 'every region must be closed and unnested');
    assert.doesNotMatch(resolved, /Document Store|documentsctl|registry-documents-client|start\/documents|apis\/documents|documents-configuration/);
    assert.doesNotMatch(resolveDocsetProductRegions(source, withDocuments), /DocsetProduct product="registry-documents"/);
  });
}

// Shared pages only link to Flow where the source preview is available.
for (const page of ['index.mdx', 'reference/index.mdx', 'reference/configuration-files.mdx']) {
  test(page + ' links to Flow only in the matching docset', () => {
    const source = readFileSync(resolve(docsRoot, page), 'utf8');
    const withFlow = { products: { 'registry-flow': { ref: 'HEAD' } } };
    assert.match(resolveDocsetProductRegions(source, withFlow), /start\/flow\//);
    assert.doesNotMatch(resolveDocsetProductRegions(source, withCoordinator), /start\/flow\/|Registry Flow/);
    assert.doesNotMatch(source, /start\/coordinator\//);
  });
}

// Guards the Registry Stack 1.0 product outcomes and their stable entry points.

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { test } from 'node:test';
import { parse } from 'yaml';
import { workspacePackageVersion } from './archive-lock.mjs';
import { coordinatorRetirementRedirects } from '../src/lib/coordinator-retirement-redirects.mjs';
import { headingSlugs } from './check-draft-links.mjs';

import { cliReferenceSidebar } from '../src/lib/cli-reference-sidebar.mjs';
import { isEntryGatedOut, omittedCliBinaries, productRoutes, selectedDocset } from '../src/lib/docset-products.mjs';
import {
  buildRelayRetirementRedirects,
  RELAY_RETIREMENT,
  RETIRED_RELAY_ROUTES,
} from '../src/lib/relay-retirement-redirects.mjs';
import { flattenSidebarGroups } from '../src/lib/sidebar.mjs';
import { readJourney } from './tutorial-runner/page.mjs';
import {
  docsetPublishesBregOpenApi,
  docsetPublishesEvidenceOid4vciOpenApi,
  docsetPublishesEvidenceOid4vpOpenApi,
  docsetPublishesDocumentGenerationOpenApi,
} from './fetch-openapi.mjs';

const siteRoot = resolve(import.meta.dirname, '..');
const configSource = readFileSync(resolve(siteRoot, 'astro.config.mjs'), 'utf8');
const fetchOpenapiSource = readFileSync(resolve(siteRoot, 'scripts/fetch-openapi.mjs'), 'utf8');
const contextSource = configSource.match(/export function resolveDocsetBuildContext[\s\S]*?^}\n/m)?.[0];
const redirectsSource = configSource.match(/export function caseworkRedirects[\s\S]*?^}\n/m)?.[0];
const caseworkRoutesSource = configSource.match(/const caseworkRoutes = \[[\s\S]*?\];/)?.[0];
assert.ok(contextSource && redirectsSource && caseworkRoutesSource,
  'could not isolate Casework docset routing');
const resolveDocsetBuildContext = new Function(
  `${contextSource.replace(/^export /, '')}; return resolveDocsetBuildContext;`,
)();
const caseworkRedirects = new Function(
  `${caseworkRoutesSource}; ${redirectsSource.replace(/^export /, '')}; return caseworkRedirects;`,
)();
const bookingRedirectsSource = configSource.match(/export function bookingRedirects[\s\S]*?^}\n/m)?.[0];
const bookingRoutesSource = configSource.match(/const bookingRoutes = productRoutes\('registry-booking'\);/)?.[0];
assert.ok(bookingRedirectsSource && bookingRoutesSource,
  'could not isolate Booking docset routing');
const bookingRedirects = new Function(
  'productRoutes',
  `${bookingRoutesSource}; ${bookingRedirectsSource.replace(/^export /, '')}; return bookingRedirects;`,
)(productRoutes);
const documentGenerationRedirectsSource = configSource.match(/export function documentGenerationRedirects[\s\S]*?^}\n/m)?.[0];
const documentGenerationRoutesSource = configSource.match(/const documentGenerationRoutes = productRoutes\('registry-document-generation'\);/)?.[0];
assert.ok(documentGenerationRedirectsSource && documentGenerationRoutesSource,
  'could not isolate Document Generation docset routing');
const documentGenerationRedirects = new Function(
  'productRoutes',
  `${documentGenerationRoutesSource}; ${documentGenerationRedirectsSource.replace(/^export /, '')}; return documentGenerationRedirects;`,
)(productRoutes);
const notificationsRedirectsSource = configSource.match(/export function notificationsRedirects[\s\S]*?^}\n/m)?.[0];
const notificationsRoutesSource = configSource.match(/const notificationsRoutes = productRoutes\('registry-notifications'\);/)?.[0];
assert.ok(notificationsRedirectsSource && notificationsRoutesSource,
  'could not isolate Notifications docset routing');
const notificationsRedirects = new Function(
  'productRoutes',
  `${notificationsRoutesSource}; ${notificationsRedirectsSource.replace(/^export /, '')}; return notificationsRedirects;`,
)(productRoutes);
const coordinatorRedirectsSource = configSource.match(/export function coordinatorRedirects[\s\S]*?^}\n/m)?.[0];
const coordinatorRoutesSource = configSource.match(/const coordinatorRoutes = productRoutes\('registry-coordinator'\);/)?.[0];
assert.ok(coordinatorRedirectsSource && coordinatorRoutesSource,
  'could not isolate Coordinator docset routing');
const coordinatorRedirects = new Function(
  'productRoutes',
  `${coordinatorRoutesSource}; ${coordinatorRedirectsSource.replace(/^export /, '')}; return coordinatorRedirects;`,
)(productRoutes);
const documentsRedirectsSource = configSource.match(/export function documentsRedirects[\s\S]*?^}\n/m)?.[0];
const documentsRoutesSource = configSource.match(/const documentsRoutes = productRoutes\('registry-documents'\);/)?.[0];
assert.ok(documentsRedirectsSource && documentsRoutesSource,
  'could not isolate Document Store docset routing');
const documentsRedirects = new Function(
  'productRoutes',
  `${documentsRoutesSource}; ${documentsRedirectsSource.replace(/^export /, '')}; return documentsRedirects;`,
)(productRoutes);
const adapterRedirectsSource = configSource.match(/export function adapterRedirects[\s\S]*?^}\n/m)?.[0];
const adapterRoutesSource = configSource.match(/const adapterRoutes = productRoutes\('registry-adapter'\);/)?.[0];
assert.ok(adapterRedirectsSource && adapterRoutesSource,
  'could not isolate Adapter docset routing');
const adapterRedirects = new Function(
  'productRoutes',
  `${adapterRoutesSource}; ${adapterRedirectsSource.replace(/^export /, '')}; return adapterRedirects;`,
)(productRoutes);
const bregRewriteRedirectsSource = configSource.match(/export function bregRewriteRedirects[\s\S]*?^}\n/m)?.[0];
const bregRewriteMovesSource = configSource.match(/const bregRewriteMoves = \[[\s\S]*?\n\];/)?.[0];
assert.ok(bregRewriteRedirectsSource && bregRewriteMovesSource,
  'could not isolate the Base Registry Engine rewrite redirects');
const bregRewriteRedirects = new Function(
  `${bregRewriteMovesSource}; ${bregRewriteRedirectsSource.replace(/^export /, '')}; return bregRewriteRedirects;`,
)();
const homepageSource = readFileSync(resolve(siteRoot, 'src/content/docs/index.mdx'), 'utf8');
const sidebarSource = configSource.match(/sidebar: \[([\s\S]*?)\n      \],\n    \}\),/)?.[1];

assert.ok(sidebarSource, 'could not isolate the Starlight sidebar configuration');

// Evaluate the trusted local sidebar expression without loading Astro or
// requiring generated artifacts. Nested product fixtures exercise the actual
// config's flattening; the OpenAPI plugin owns its generated tag hierarchy.
const generatedProducts = new Map(['Manifest', 'Evidence'].map((label) => [
  label,
  {
    label,
    items: [{
      label: 'Guides',
      items: [
        { label: 'Introduction', slug: `products/${label}/intro`, badge: 'Beta' },
        {
          label: 'Details',
          items: [{ label: 'Contract', link: `/products/${label}/contract/`, attrs: { class: 'contract' } }],
        },
      ],
    }],
  },
]));
const apiConfigSource = configSource.match(/starlightOpenAPI\((\[[\s\S]*?\])\),/)?.[1];
assert.ok(apiConfigSource, 'could not isolate the OpenAPI plugin configuration');
// Each product's operations fill their own createOpenAPISidebarGroup()
// placeholder, which the plugin replaces with the generated group. The
// fixture names the base in the generated tag, so two groups with the same
// label never compare equal.
function openApiGroup(base, label) {
  return { label, collapsed: true, items: [{ label: `Generated tag (${base})`, items: [] }] };
}
function openApiSchema(base, group) {
  return { base, schema: `./openapi/${base.slice('reference/apis/'.length)}.openapi.json`,
    sidebar: { group, label: group.label, collapsed: true } };
}
const evidenceOpenApiSidebarGroup = openApiGroup('reference/apis/evidence', 'API operations');
const evidenceOpenApiSchema = openApiSchema('reference/apis/evidence', evidenceOpenApiSidebarGroup);
const evidenceOid4vciOpenApiSidebarGroup = openApiGroup('reference/apis/evidence-oid4vci', 'API operations (wallet delivery)');
const evidenceOid4vciOpenApiSchema = openApiSchema('reference/apis/evidence-oid4vci', evidenceOid4vciOpenApiSidebarGroup);
const evidenceOid4vpOpenApiSidebarGroup = openApiGroup('reference/apis/evidence-oid4vp', 'API operations (wallet presentation)');
const evidenceOid4vpOpenApiSchema = openApiSchema('reference/apis/evidence-oid4vp', evidenceOid4vpOpenApiSidebarGroup);
const caseworkOpenApiSidebarGroup = openApiGroup('reference/apis/casework', 'API operations');
const caseworkOpenApiSchema = openApiSchema('reference/apis/casework', caseworkOpenApiSidebarGroup);
const bookingOpenApiSidebarGroup = openApiGroup('reference/apis/booking', 'API operations');
const bookingOpenApiSchema = openApiSchema('reference/apis/booking', bookingOpenApiSidebarGroup);
const notificationsOpenApiSidebarGroup = openApiGroup('reference/apis/notifications', 'API operations');
const notificationsOpenApiSchema = openApiSchema('reference/apis/notifications', notificationsOpenApiSidebarGroup);
const coordinatorOpenApiSidebarGroup = openApiGroup('reference/apis/coordinator', 'API operations');
const coordinatorOpenApiSchema = openApiSchema('reference/apis/coordinator', coordinatorOpenApiSidebarGroup);
const documentsOpenApiSidebarGroup = openApiGroup('reference/apis/documents', 'API operations');
const documentsOpenApiSchema = openApiSchema('reference/apis/documents', documentsOpenApiSidebarGroup);
const discoveryOpenApiSidebarGroup = openApiGroup('reference/apis/discovery', 'API operations');
const discoveryOpenApiSchema = openApiSchema('reference/apis/discovery', discoveryOpenApiSidebarGroup);
const documentGenerationOpenApiSidebarGroup = openApiGroup('reference/apis/document-generation', 'API operations');
const documentGenerationOpenApiSchema = openApiSchema('reference/apis/document-generation', documentGenerationOpenApiSidebarGroup);
const bregOpenApiSidebarGroup = openApiGroup('reference/apis/breg', 'API operations (facility template)');
const bregOpenApiSchema = openApiSchema('reference/apis/breg', bregOpenApiSidebarGroup);
// The product groups in the order the sidebar factory takes them; BReg's
// group is a separate parameter.
const productOpenApiSidebarGroups = [
  evidenceOpenApiSidebarGroup,
  evidenceOid4vciOpenApiSidebarGroup,
  evidenceOid4vpOpenApiSidebarGroup,
  caseworkOpenApiSidebarGroup,
  bookingOpenApiSidebarGroup,
  notificationsOpenApiSidebarGroup,
  coordinatorOpenApiSidebarGroup,
  documentsOpenApiSidebarGroup,
  discoveryOpenApiSidebarGroup,
  documentGenerationOpenApiSidebarGroup,
];
const openApiSidebarGroups = [...productOpenApiSidebarGroups, bregOpenApiSidebarGroup];
const apiSchemaFactory = new Function(
  'hasEvidenceOid4vciOpenApi',
  'hasEvidenceOid4vpOpenApi',
  'hasBregOpenApi',
  'hasCasework',
  'hasBooking',
  'hasNotifications',
  'hasCoordinator',
  'hasDocuments',
  'hasDiscovery',
  'hasDocumentGenerationOpenApi',
  'evidenceOpenApiSchema',
  'evidenceOid4vciOpenApiSchema',
  'evidenceOid4vpOpenApiSchema',
  'caseworkOpenApiSchema',
  'bookingOpenApiSchema',
  'notificationsOpenApiSchema',
  'coordinatorOpenApiSchema',
  'documentsOpenApiSchema',
  'discoveryOpenApiSchema',
  'documentGenerationOpenApiSchema',
  'bregOpenApiSchema',
  `return ${apiConfigSource};`,
);
const apiSchemaArguments = [
  evidenceOpenApiSchema,
  evidenceOid4vciOpenApiSchema,
  evidenceOid4vpOpenApiSchema,
  caseworkOpenApiSchema,
  bookingOpenApiSchema,
  notificationsOpenApiSchema,
  coordinatorOpenApiSchema,
  documentsOpenApiSchema,
  discoveryOpenApiSchema,
  documentGenerationOpenApiSchema,
  bregOpenApiSchema,
];
const apiSchemas = apiSchemaFactory(true, true, true, true, true, true, true, true, true, true, ...apiSchemaArguments);
assert.ok(apiSchemas.includes(bregOpenApiSchema), 'the current docset registers the BReg OpenAPI schema');
const sidebarFactory = new Function(
  'cliReferenceSidebar',
  'generatedProduct',
  'optionalGeneratedProduct',
  'flattenSidebarGroups',
  'omittedCliBinaries',
  'hasCasework',
  'hasBooking',
  'hasDocumentGeneration',
  'hasNotifications',
  'hasBregServices',
  'hasCoordinator',
  'hasDocuments',
  'hasAdapter',
  'hasDiscovery',
  'hasDocumentGenerationOpenApi',
  'selectedDocset',
  'hasBregOpenApi',
  'bregOpenApiSidebarGroup',
  'hasEvidenceOid4vciOpenApi',
  'hasEvidenceOid4vpOpenApi',
  'evidenceOpenApiSidebarGroup',
  'evidenceOid4vciOpenApiSidebarGroup',
  'evidenceOid4vpOpenApiSidebarGroup',
  'caseworkOpenApiSidebarGroup',
  'bookingOpenApiSidebarGroup',
  'notificationsOpenApiSidebarGroup',
  'coordinatorOpenApiSidebarGroup',
  'documentsOpenApiSidebarGroup',
  'discoveryOpenApiSidebarGroup',
  'documentGenerationOpenApiSidebarGroup',
  `return [${sidebarSource}];`,
);
const sidebarArguments = [
  cliReferenceSidebar,
  (label) => {
    assert.ok(generatedProducts.has(label), `unexpected generated product: ${label}`);
    return generatedProducts.get(label);
  },
  (label) => generatedProducts.get(label) ?? null,
  flattenSidebarGroups,
  omittedCliBinaries,
];
// The whole-site sidebar publishes every product, so every page is seated.
const everyProductDocset = {
  products: {
    'registry-casework': {},
    'registry-booking': {},
    'registry-document-generation': {},
    'registry-notifications': {},
    'registry-breg-services': {},
    'registry-coordinator': {},
    'registry-documents': {},
    'registry-adapter': {},
    'registry-discovery': {},
  },
};
const sidebar = sidebarFactory(...sidebarArguments, true, true, true, true, true, true, true, true, true, true, everyProductDocset,
  true, bregOpenApiSidebarGroup, true, true, ...productOpenApiSidebarGroups);

const notificationsPageRoutes = [
  '/start/notifications/',
  '/tutorials/first-notifications/',
  '/configure/notifications/',
  '/operate/notifications/',
  '/reference/notifications-configuration/',
  '/reference/apis/registry-notifications/',
  '/security/notifications/',
];
const coordinatorPageRoutes = [
  '/start/coordinator/',
  '/tutorials/review-an-application-and-send-a-notice/',
  '/configure/coordinator/',
  '/operate/coordinator/',
  '/reference/coordinator-configuration/',
  '/reference/apis/registry-coordinator/',
  '/security/coordinator/',
];
const documentsPageRoutes = [
  '/start/documents/',
  '/tutorials/first-documents/',
  '/operate/documents/',
  '/reference/documents-configuration/',
  '/reference/apis/registry-documents/',
  '/security/documents/',
];
const adapterPageRoutes = [
  '/configure/adapter/',
  '/configure/adapter-routes/',
  '/configure/adapter-consultation/',
  '/configure/adapter-jobs/',
  '/configure/adapter-ingestion-jobs/',
  '/configure/adapter-packs/',
  '/operate/adapter/',
  '/reference/adapter-effective-contract/',
  '/security/adapter/',
];

function section(label) {
  const group = sidebar.find((item) => item.label === label);
  assert.ok(group, `missing sidebar section: ${label}`);
  return group;
}

function topLevelLabels(source) {
  return [...source.matchAll(/^          label: '([^']+)',$/gm)].map((match) => match[1]);
}

function topLevelSection(source, label) {
  const matches = [...source.matchAll(/^          label: '([^']+)',$/gm)];
  const position = matches.findIndex((match) => match[1] === label);
  if (position === -1) return null;
  const start = matches[position].index;
  const end = matches[position + 1]?.index ?? source.length;
  return source.slice(start, end);
}

function hasDocForSlug(slug) {
  return [
    resolve(siteRoot, 'src/content/docs', `${slug}.mdx`),
    resolve(siteRoot, 'src/content/docs', slug, 'index.mdx'),
  ].some((path) => existsSync(path) && !/^draft: true$/m.test(readFileSync(path, 'utf8')));
}

// Every slug the built site publishes from the hand-authored content
// collection, in the form the sidebar uses to address it: `start/breg-quickstart`
// for a leaf file, `configure` for a directory index, and the empty string for
// the homepage. Starlight's `draft: true` is what removes a page from the built
// site, so a draft page is not published and is not expected to be navigable.
//
// Product documentation under `products/` is pulled from the source repos by
// scripts/sync-repo-docs.mjs and seated by scripts/generate-sidebar.mjs, which
// generate-sidebar.test.mjs already pins doc-for-doc against the manifest. It
// is also a build artifact, absent until `npm run generate` runs, so this walk
// skips it rather than asserting on a tree that may not exist.
function publishedSlugs() {
  const root = resolve(siteRoot, 'src/content/docs');
  const slugs = [];

  function walk(directory, prefix) {
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      const path = resolve(directory, entry.name);
      if (entry.isDirectory()) {
        if (prefix === '' && entry.name === 'products') continue;
        walk(path, `${prefix}${entry.name}/`);
        continue;
      }
      if (!/\.mdx?$/.test(entry.name)) continue;
      if (/^draft: true$/m.test(readFileSync(path, 'utf8'))) continue;
      const name = entry.name.replace(/\.mdx?$/, '');
      slugs.push(name === 'index' ? prefix.slice(0, -1) : `${prefix}${name}`);
    }
  }

  walk(root, '');
  return slugs.sort();
}

// Every slug the hand-authored sidebar addresses. Three sources feed it,
// because three things put an entry in that array.
function seatedSlugs() {
  const seated = new Set([...sidebarSource.matchAll(/slug: '([^']+)'/g)].map((m) => m[1]));
  // The homepage is seated by route rather than by slug.
  if (/link: '\/'/.test(sidebarSource)) seated.add('');
  // The command-line reference group is spread in from
  // src/lib/cli-reference-sidebar.mjs, so its slugs never appear in the config
  // text. That module returns [] while the generated index carries
  // `draft: true`, which is the same state in which the generated CLI pages are
  // themselves draft and so are not published either.
  //
  // That group seats the index, the binaries, and every subcommand page the
  // docset publishes, which the module reads from the generated tree, so a
  // catalog that adds a command seats it without an edit here.
  for (const group of cliReferenceSidebar()) {
    for (const item of group.items) seated.add(item.slug);
  }
  return seated;
}

// Published pages the sidebar deliberately does not seat, each with the reason
// it is acceptable that it stays unreachable from the navigation.
//
// The sidebar is the whole of this site's navigation: RegistryHeader.astro
// renders a wordmark, search, the docset switcher, a theme selector, and a
// GitHub link, and nothing else. A published page with no seat is reachable
// only by search or by already knowing its URL, so an entry here is a debt,
// not a category. Add one only with the decision that keeps the page
// published, and delete it the moment the page gets a seat.
const UNSEATED_PUBLISHED_PAGES = new Map([]);

function assertOrdered(source, expectations, label) {
  let position = -1;
  for (const expectation of expectations) {
    const next = source.indexOf(expectation, position + 1);
    assert.ok(next > position, `missing or misplaced ${label}: ${expectation}`);
    position = next;
  }
}

// Product names give readers a short, stable place to return to. Start helps
// readers choose a product before they enter its tutorials or references.
test('uses the product navigation in its published order', () => {
  assert.deepEqual(topLevelLabels(sidebarSource), [
    'Start',
    'Registry Evidence',
    'Base Registry Engine',
    'Registry Casework',
    'Registry Booking',
    'Registry Document Generation',
    'Registry Notifications',
    'Registry Coordinator',
    'Registry Flow',
    'Registry Document Store',
    'Registry Adapter',
    'Registry Discovery',
    'Operations',
    'Design',
    'Reference',
  ]);
});

test('selects Casework routes, sidebar, and API from the docset product manifest', () => {
  const docsets = {
    current: 'latest',
    released: 'v0.29.0',
    docsets: [
      { id: 'latest', status: 'current', availability: 'unreleased', path: '/dev/', products: { 'registry-flow': { ref: 'HEAD' }, 'registry-casework': { ref: 'HEAD' }, 'registry-booking': { ref: 'HEAD' }, 'registry-document-generation': { ref: 'HEAD' }, 'registry-adapter': { ref: 'HEAD' }, 'registry-discovery': { ref: 'HEAD' } } },
      // The last archive that predates the OID4VCI supporting service's document.
      { id: 'v0.19.0', status: 'archived', availability: 'released', path: '/v/0.19.0/', products: {} },
      { id: 'v0.29.0', status: 'archived', availability: 'released', path: '/v/0.29.0/', products: {} },
      { id: 'v0.30.0', status: 'archived', availability: 'candidate', path: '/v/0.30.0/', products: { 'registry-casework': { ref: 'v0.30.0' } } },
      // A docset that carries Notifications without Booking, so the Notifications
      // operations are not the last of every registered schema.
      // It also carries the Base Registry Engine citizen services.
      { id: 'v0.31.0', status: 'archived', availability: 'candidate', path: '/v/0.31.0/', products: { 'registry-casework': { ref: 'v0.31.0' }, 'registry-notifications': { ref: 'v0.31.0' }, 'registry-breg-services': { ref: 'v0.31.0' } } },
      // A docset that carries the Coordinator after Notifications and without
      // Booking, so the Coordinator operations follow a skipped schema.
      { id: 'v0.41.0', status: 'archived', availability: 'candidate', path: '/v/0.41.0/', products: { 'registry-casework': { ref: 'v0.41.0' }, 'registry-notifications': { ref: 'v0.41.0' }, 'registry-coordinator': { ref: 'v0.41.0' } } },
      // The first archive that publishes the Base Registry Engine facility API.
      { id: 'v0.42.0', status: 'archived', availability: 'candidate', path: '/v/0.42.0/', products: {} },
      // A docset that carries the Document Store beside Casework alone, so its
      // operations follow skipped product schemas and precede the BReg one.
      { id: 'v0.44.0', status: 'archived', availability: 'candidate', path: '/v/0.44.0/', products: { 'registry-casework': { ref: 'v0.44.0' }, 'registry-documents': { ref: 'v0.44.0' } } },
      { id: 'v0.48.0', status: 'archived', availability: 'released', path: '/v/0.48.0/', products: { 'registry-document-generation': { ref: 'v0.48.0' } } },
      { id: 'v0.49.0', status: 'archived', availability: 'released', path: '/v/0.49.0/', products: { 'registry-document-generation': { ref: 'v0.49.0' } } },
    ],
  };
  for (const [id, env, hasCasework, hasBooking, hasDocumentGeneration, hasNotifications, hasBregServices, hasCoordinator, hasDocuments, hasAdapter] of [
    ['latest', {}, true, true, true, false, false, false, false, true],
    ['v0.19.0', {}, false, false, false, false, false, false, false, false],
    ['v0.29.0', {}, false, false, false, false, false, false, false, false],
    ['v0.30.0', {}, true, false, false, false, false, false, false, false],
    ['v0.30.0', { DOCS_RELEASED_ARCHIVE: 'true' }, true, false, false, false, false, false, false, false],
    ['v0.31.0', {}, true, false, false, true, true, false, false, false],
    ['v0.41.0', {}, true, false, false, true, false, true, false, false],
    ['v0.42.0', {}, false, false, false, false, false, false, false, false],
    ['v0.44.0', {}, true, false, false, false, false, false, true, false],
    ['v0.48.0', {}, false, false, true, false, false, false, false, false],
    ['v0.49.0', {}, false, false, true, false, false, false, false, false],
  ]) {
    const context = resolveDocsetBuildContext(docsets, { DOCS_DOCSET: id, ...env });
    const hasBregOpenApi = docsetPublishesBregOpenApi(context.selectedDocset, docsets.current);
    const hasEvidenceOid4vciOpenApi = docsetPublishesEvidenceOid4vciOpenApi(context.selectedDocset, docsets.current);
    const hasEvidenceOid4vpOpenApi = docsetPublishesEvidenceOid4vpOpenApi(context.selectedDocset, docsets.current);
    const hasDiscovery = Boolean(context.selectedDocset.products['registry-discovery']);
    const hasDocumentGenerationOpenApi = docsetPublishesDocumentGenerationOpenApi(context.selectedDocset, docsets.current);
    assert.equal(context.hasCasework, hasCasework, id);
    assert.equal(context.hasBooking, hasBooking, id);
    assert.equal(context.hasDocumentGeneration, hasDocumentGeneration, id);
    assert.equal(context.hasNotifications, hasNotifications, id);
    assert.equal(context.hasBregServices, hasBregServices, id);
    assert.equal(context.hasCoordinator, hasCoordinator, id);
    assert.equal(context.hasDocuments, hasDocuments, id);
    assert.equal(context.hasAdapter, hasAdapter, id);
    const docsetSidebar = sidebarFactory(
      ...sidebarArguments,
      context.hasCasework,
      context.hasBooking,
      context.hasDocumentGeneration,
      context.hasNotifications,
      context.hasBregServices,
      context.hasCoordinator,
      context.hasDocuments,
      context.hasAdapter,
      hasDiscovery,
      hasDocumentGenerationOpenApi,
      context.selectedDocset,
      hasBregOpenApi,
      bregOpenApiSidebarGroup,
      hasEvidenceOid4vciOpenApi,
      hasEvidenceOid4vpOpenApi,
      ...productOpenApiSidebarGroups,
    );
    assert.equal(docsetSidebar.some((item) => item.label === 'Registry Casework'), hasCasework, id);
    assert.equal(docsetSidebar.some((item) => item.label === 'Registry Booking'), hasBooking, id);
    assert.equal(docsetSidebar.some((item) => item.label === 'Registry Document Generation'), hasDocumentGeneration, id);
    assert.equal(docsetSidebar.some((item) => item.label === 'Registry Notifications'), hasNotifications, id);
    assert.equal(docsetSidebar.some((item) => item.label === 'Registry Coordinator'), hasCoordinator, id);
    assert.equal(docsetSidebar.some((item) => item.label === 'Registry Flow'), id === 'latest', id);
    assert.equal(docsetSidebar.some((item) => item.label === 'Registry Document Store'), hasDocuments, id);
    assert.equal(docsetSidebar.some((item) => item.label === 'Registry Adapter'), hasAdapter, id);
    // The citizen services are seated inside the Base Registry Engine section,
    // which every docset publishes.
    const docsetBreg = docsetSidebar.find((item) => item.label === 'Base Registry Engine');
    assert.ok(docsetBreg, id);
    const connections = docsetBreg.items.find((item) => item.label === 'Connect other services');
    assert.equal(connections.items.some((item) => item.slug === 'configure/citizen-chat-assistant'), hasBregServices, id);
    // The BReg facility API is published by the current docset and by release
    // docsets from v0.42.0 onward, archived or not.
    assert.equal(hasBregOpenApi, id === 'latest' || id === 'v0.42.0' || id === 'v0.44.0' || id === 'v0.48.0' || id === 'v0.49.0', id);
    assert.equal(docsetBreg.items.includes(bregOpenApiSidebarGroup), hasBregOpenApi, id);
    // The OID4VCI document is published by the current docset and by release
    // docsets from v0.20.0 onward.
    assert.equal(hasEvidenceOid4vciOpenApi, id !== 'v0.19.0', id);
    assert.equal(hasEvidenceOid4vpOpenApi, ['latest', 'v0.48.0', 'v0.49.0'].includes(id), id);
    assert.equal(hasDocumentGenerationOpenApi, ['latest', 'v0.49.0'].includes(id), id);
    const docsetSchemas = apiSchemaFactory(
      hasEvidenceOid4vciOpenApi,
      hasEvidenceOid4vpOpenApi,
      hasBregOpenApi,
      context.hasCasework,
      context.hasBooking,
      context.hasNotifications,
      context.hasCoordinator,
      context.hasDocuments,
      hasDiscovery,
      hasDocumentGenerationOpenApi,
      ...apiSchemaArguments,
    );
    assert.equal(
      docsetSchemas.length,
      1 + Number(hasEvidenceOid4vciOpenApi) + Number(hasEvidenceOid4vpOpenApi) + Number(hasCasework) + Number(hasBooking) +
        Number(hasNotifications) + Number(hasCoordinator) + Number(hasDocuments) + Number(hasDiscovery) + Number(hasDocumentGenerationOpenApi) + Number(hasBregOpenApi),
      id,
    );
    // Each product group seats the group of its own schema and no other,
    // whichever products come before it in this docset.
    const seatedGroups = (group) => group.items.filter((item) => openApiSidebarGroups.includes(item));
    const docsetEvidence = docsetSidebar.find((item) => item.label === 'Registry Evidence');
    assert.deepEqual(
      seatedGroups(docsetEvidence),
      [
        evidenceOpenApiSidebarGroup,
        ...(hasEvidenceOid4vciOpenApi ? [evidenceOid4vciOpenApiSidebarGroup] : []),
        ...(hasEvidenceOid4vpOpenApi ? [evidenceOid4vpOpenApiSidebarGroup] : []),
      ],
      id,
    );
    assert.deepEqual(seatedGroups(docsetBreg), hasBregOpenApi ? [bregOpenApiSidebarGroup] : [], id);
    assert.equal(docsetSchemas.includes(documentGenerationOpenApiSchema), hasDocumentGenerationOpenApi, id);
    const docsetDocumentGeneration = docsetSidebar.find((item) => item.label === 'Registry Document Generation');
    assert.deepEqual(docsetDocumentGeneration ? seatedGroups(docsetDocumentGeneration) : [], hasDocumentGenerationOpenApi ? [documentGenerationOpenApiSidebarGroup] : [], id);
    const docsetDiscovery = docsetSidebar.find((item) => item.label === 'Registry Discovery');
    assert.deepEqual(
      seatedGroups(docsetDiscovery),
      hasDiscovery ? [discoveryOpenApiSidebarGroup] : [],
      id,
    );
    for (const [label, present, group] of [
      ['Registry Casework', hasCasework, caseworkOpenApiSidebarGroup],
      ['Registry Booking', hasBooking, bookingOpenApiSidebarGroup],
      ['Registry Notifications', hasNotifications, notificationsOpenApiSidebarGroup],
      ['Registry Coordinator', hasCoordinator, coordinatorOpenApiSidebarGroup],
      ['Registry Document Store', hasDocuments, documentsOpenApiSidebarGroup],
    ]) {
      if (!present) continue;
      assert.deepEqual(seatedGroups(docsetSidebar.find((item) => item.label === label)), [group], `${id} ${label}`);
    }
    // Every registered schema is seated exactly once, and nothing else is.
    const seated = docsetSidebar.flatMap(seatedGroups);
    assert.equal(seated.length, docsetSchemas.length, id);
    assert.deepEqual(new Set(seated), new Set(docsetSchemas.map((schema) => schema.sidebar.group)), id);
    const redirects = caseworkRedirects(context.hasCasework, context.currentDocsetRedirect);
    assert.equal(redirects['/operate/casework/'] !== undefined, !hasCasework, id);
    assert.equal(redirects['/tutorials/first-casework.md'] !== undefined, !hasCasework, id);
    const bookingRedirectsResult = bookingRedirects(context.hasBooking, context.currentDocsetRedirect);
    assert.equal(bookingRedirectsResult['/reference/apis/registry-booking/'] !== undefined, !hasBooking, id);
    assert.equal(bookingRedirectsResult['/tutorials/first-booking.md'] !== undefined, !hasBooking, id);
    const documentGenerationRedirectsResult = documentGenerationRedirects(context.hasDocumentGeneration, context.currentDocsetRedirect);
    assert.equal(documentGenerationRedirectsResult['/reference/document-generation-configuration/'] !== undefined, !context.hasDocumentGeneration, id);
    assert.equal(documentGenerationRedirectsResult['/tutorials/first-document-generation.md'] !== undefined, !context.hasDocumentGeneration, id);
    // The current docset publishes the Adapter, so a docset without it sends
    // each Adapter route, and its Markdown twin, to the same current route.
    const adapterRedirectsResult = adapterRedirects(context.hasAdapter, context.currentDocsetRedirect);
    for (const route of adapterPageRoutes) {
      const twin = `${route.slice(0, -1)}.md`;
      const target = hasAdapter ? undefined : context.currentDocsetRedirect(route);
      assert.equal(adapterRedirectsResult[route], target, `${id} ${route}`);
      assert.equal(adapterRedirectsResult[twin], target, `${id} ${twin}`);
    }
    const notificationsRedirectsResult = notificationsRedirects(
      context.hasNotifications,
      context.currentHasNotifications,
      context.currentDocsetRedirect,
    );
    // The current docset does not publish Notifications, so a docset without it
    // sends every Notifications route, and its Markdown twin, to the current
    // docset's home page instead of redirecting a route to itself.
    const home = context.currentDocsetRedirect('/');
    for (const route of notificationsPageRoutes) {
      const twin = `${route.slice(0, -1)}.md`;
      assert.equal(notificationsRedirectsResult[route], hasNotifications ? undefined : home, `${id} ${route}`);
      assert.equal(notificationsRedirectsResult[twin], hasNotifications ? undefined : home, `${id} ${twin}`);
    }
    // The same rule for the Coordinator pages while the current docset does
    // not publish the Coordinator.
    const coordinatorRedirectsResult = coordinatorRedirects(
      context.hasCoordinator,
      context.currentHasCoordinator,
      context.currentDocsetRedirect,
    );
    for (const route of coordinatorPageRoutes) {
      const twin = `${route.slice(0, -1)}.md`;
      assert.equal(coordinatorRedirectsResult[route], hasCoordinator ? undefined : home, `${id} ${route}`);
      assert.equal(coordinatorRedirectsResult[twin], hasCoordinator ? undefined : home, `${id} ${twin}`);
    }
    // The same rule for the Document Store pages while the current docset
    // does not publish the Document Store.
    const documentsRedirectsResult = documentsRedirects(
      context.hasDocuments,
      context.currentHasDocuments,
      context.currentDocsetRedirect,
    );
    for (const route of documentsPageRoutes) {
      const twin = `${route.slice(0, -1)}.md`;
      assert.equal(documentsRedirectsResult[route], hasDocuments ? undefined : home, `${id} ${route}`);
      assert.equal(documentsRedirectsResult[twin], hasDocuments ? undefined : home, `${id} ${twin}`);
    }
  }
  // When the current docset publishes Notifications, a docset without it sends each
  // Notifications route to the same route of the current docset.
  const activated = {
    ...docsets,
    docsets: docsets.docsets.map((docset) => docset.id === 'latest'
      ? { ...docset, products: { ...docset.products, 'registry-notifications': { ref: 'HEAD' } } }
      : docset),
  };
  for (const [id, env, expected] of [
    ['latest', {}, {}],
    ['v0.29.0', {}, Object.fromEntries(notificationsPageRoutes.flatMap((route) => {
      const target = `https://docs.registrystack.org/dev${route}`;
      return [[route, target], [`${route.slice(0, -1)}.md`, target]];
    }))],
  ]) {
    const context = resolveDocsetBuildContext(activated, { DOCS_DOCSET: id, ...env });
    assert.equal(context.currentHasNotifications, true, id);
    assert.deepEqual(
      notificationsRedirects(context.hasNotifications, context.currentHasNotifications, context.currentDocsetRedirect),
      expected,
      id,
    );
  }
  // A non-archived build without Notifications never redirects a route to itself.
  const unpublished = resolveDocsetBuildContext(docsets, { DOCS_DOCSET: 'latest', DOCS_BASE: '/dev/' });
  for (const [route, target] of Object.entries(notificationsRedirects(
    unpublished.hasNotifications,
    unpublished.currentHasNotifications,
    unpublished.currentDocsetRedirect,
  ))) {
    assert.equal(target, '/dev/', route);
  }
  // When the current docset publishes the Coordinator, a docset without it
  // sends each Coordinator route to the same route of the current docset.
  const coordinatorActivated = {
    ...docsets,
    docsets: docsets.docsets.map((docset) => docset.id === 'latest'
      ? { ...docset, products: { ...docset.products, 'registry-coordinator': { ref: 'HEAD' } } }
      : docset),
  };
  for (const [id, env, expected] of [
    ['latest', {}, {}],
    ['v0.29.0', {}, Object.fromEntries(coordinatorPageRoutes.flatMap((route) => {
      const target = `https://docs.registrystack.org/dev${route}`;
      return [[route, target], [`${route.slice(0, -1)}.md`, target]];
    }))],
  ]) {
    const context = resolveDocsetBuildContext(coordinatorActivated, { DOCS_DOCSET: id, ...env });
    assert.equal(context.currentHasCoordinator, true, id);
    assert.deepEqual(
      coordinatorRedirects(context.hasCoordinator, context.currentHasCoordinator, context.currentDocsetRedirect),
      expected,
      id,
    );
  }
  const coordinatorUnpublished = resolveDocsetBuildContext(docsets, { DOCS_DOCSET: 'latest', DOCS_BASE: '/dev/' });
  for (const [route, target] of Object.entries(coordinatorRedirects(
    coordinatorUnpublished.hasCoordinator,
    coordinatorUnpublished.currentHasCoordinator,
    coordinatorUnpublished.currentDocsetRedirect,
  ))) {
    assert.equal(target, '/dev/', route);
  }
  // When the current docset publishes the Document Store, a docset without it
  // sends each Document Store route to the same route of the current docset.
  const documentsActivated = {
    ...docsets,
    docsets: docsets.docsets.map((docset) => docset.id === 'latest'
      ? { ...docset, products: { ...docset.products, 'registry-documents': { ref: 'HEAD' } } }
      : docset),
  };
  for (const [id, env, expected] of [
    ['latest', {}, {}],
    ['v0.29.0', {}, Object.fromEntries(documentsPageRoutes.flatMap((route) => {
      const target = `https://docs.registrystack.org/dev${route}`;
      return [[route, target], [`${route.slice(0, -1)}.md`, target]];
    }))],
  ]) {
    const context = resolveDocsetBuildContext(documentsActivated, { DOCS_DOCSET: id, ...env });
    assert.equal(context.currentHasDocuments, true, id);
    assert.deepEqual(
      documentsRedirects(context.hasDocuments, context.currentHasDocuments, context.currentDocsetRedirect),
      expected,
      id,
    );
  }
  assert.match(fetchOpenapiSource, /\(repoId === 'registry-casework' \|\| repoId === 'registry-booking' \|\| repoId === 'registry-notifications' \|\| repoId === 'registry-coordinator' \|\| repoId === 'registry-documents'\) && !docset\.products\[repoId\]/);
  for (const route of [
    '/start/casework/',
    '/tutorials/first-casework/',
    '/tutorials/review-breg-changes-in-casework/',
    '/configure/casework/',
    '/operate/casework/',
    '/reference/apis/registry-casework/',
  ]) {
    assert.match(configSource, new RegExp(`'${route}'`));
  }
  assert.match(configSource, /\.\.\.caseworkRedirects\(hasCasework, currentDocsetRedirect\)/);
  assert.match(configSource, /\.\.\.bookingRedirects\(hasBooking, currentDocsetRedirect\)/);
  assert.match(configSource, /\.\.\.documentGenerationRedirects\(hasDocumentGeneration, currentDocsetRedirect\)/);
  assert.match(configSource, /\.\.\.notificationsRedirects\(hasNotifications, currentHasNotifications, currentDocsetRedirect\)/);
  assert.match(configSource, /\.\.\.coordinatorRedirects\(hasCoordinator, currentHasCoordinator, currentDocsetRedirect\)/);
  assert.match(configSource, /\.\.\.documentsRedirects\(hasDocuments, currentHasDocuments, currentDocsetRedirect\)/);
  assert.match(configSource, /\.\.\.adapterRedirects\(hasAdapter, currentDocsetRedirect\)/);
});

test('starts with only Start expanded and all secondary groups collapsed', () => {
  for (const group of sidebar) {
    assert.equal(
      group.collapsed === true,
      group.label !== 'Start',
      `unexpected initial expansion for ${group.label}`,
    );
    for (const item of group.items.filter((item) => item.items)) {
      assert.equal(item.collapsed, true, `${group.label} / ${item.label} must start collapsed`);
    }
  }
});

test('requires at most two groups to reach a hand-authored page', () => {
  function walk(items, parents = []) {
    for (const item of items) {
      if (openApiSidebarGroups.includes(item)) continue;
      if (!item.items) continue;
      const path = [...parents, item.label];
      assert.ok(path.length <= 2, `sidebar adds a third group: ${path.join(' / ')}`);
      walk(item.items, path);
    }
  }
  walk(sidebar);
});

test('keeps consumer and wallet-provider guidance in separate Evidence groups', () => {
  const evidence = section('Registry Evidence');
  const consumer = evidence.items.find((item) => item.label === 'Call from an application');
  const wallet = evidence.items.find((item) => item.label === 'Wallet delivery');
  assert.ok(consumer, 'Evidence must provide an application-consumer entry point');
  assert.ok(wallet, 'Evidence must provide a separate wallet-provider entry point');
  assert.deepEqual(consumer.items.map((item) => item.slug), [
    'tutorials/request-evidence-from-an-application',
    'configure/request-an-access-token',
    'configure/verify-an-evidence-answer',
  ]);
  assert.deepEqual(wallet.items.map((item) => item.slug), [
    'configure/enable-sd-jwt-vc',
    'configure/evidence-oid4vci',
    'configure/evidence-oid4vp',
  ]);
  assert.equal(evidence.items[1].slug, 'tutorials/first-evidence-assertion');
  assert.equal(evidence.items[2].label, 'Choose what to share');
  assert.equal(evidence.items[3], consumer, 'consumer entry point follows the examples it builds on');
});

test('seats generated product references directly below Reference without losing leaf attributes', () => {
  const reference = section('Reference');
  for (const [label, product] of [
    ['Registry Manifest', 'Manifest'],
    ['Registry Evidence', 'Evidence'],
  ]) {
    const group = reference.items.find((item) => item.label === label);
    assert.ok(group, `missing generated reference group: ${label}`);
    const fixture = generatedProducts.get(product).items[0].items;
    assert.deepEqual(group.items, [fixture[0], fixture[1].items[0]]);
  }
});

test('uses the formal product names for top-level sections', () => {
  for (const product of [
    'Registry Evidence',
    'Base Registry Engine',
    'Registry Casework',
    'Registry Booking',
    'Registry Document Generation',
    'Registry Notifications',
    'Registry Coordinator',
    'Registry Flow',
    'Registry Document Store',
    'Registry Adapter',
    'Registry Discovery',
  ]) {
    assert.ok(topLevelSection(sidebarSource, product), `could not isolate ${product}`);
  }

  // Short forms are what made one product look like several. `BReg` and
  // `Discovery` are ordinary inside a page that has already named
  // the product; a top-level label is where a reader arrives, so it carries
  // the full name or none at all.
  for (const label of topLevelLabels(sidebarSource)) {
    for (const [shortForm, formal] of [
      ['Discovery', 'Registry Discovery'],
      ['Document Generation', 'Registry Document Generation'],
      ['BReg', 'Base Registry Engine'],
      ['Evidence', 'Registry Evidence'],
    ]) {
      if (!label.includes(shortForm)) continue;
      assert.ok(
        label.includes(formal),
        `top-level label "${label}" uses ${shortForm} where the formal name is ${formal}`,
      );
    }
  }
});

test('publishes one overview route for every section that has one', () => {
  for (const [label, route] of [
    ['Start', "link: '/'"],
    ['Registry Evidence', "slug: 'start/evidence-quickstart'"],
    ['Base Registry Engine', "slug: 'start/breg-quickstart'"],
    ['Registry Casework', "slug: 'start/casework'"],
    ['Registry Document Generation', "slug: 'start/registry-document-generation'"],
    ['Registry Notifications', "slug: 'start/notifications'"],
    ['Registry Coordinator', "slug: 'start/coordinator'"],
    ['Registry Flow', "slug: 'start/flow'"],
    ['Registry Document Store', "slug: 'start/documents'"],
    ['Operations', "slug: 'operate'"],
    ['Reference', "slug: 'reference'"],
  ]) {
    const section = topLevelSection(sidebarSource, label);
    assert.ok(section, `could not isolate ${label}`);
    assert.match(section, new RegExp(route.replaceAll(/[.*+?^${}()|[\]\\]/g, '\\$&')));
  }
});

// A page that names one product belongs under that product while the reader is
// still adopting it, so a reader following one adoption path never leaves it.
// Operations is the exception the operator earns: after handoff the
// reader is on call for a running deployment, not choosing a product, so pages
// that name a runtime sit beside the ones that do not.
test('files adoption-time pages under their product', () => {
  // Registry Evidence's security model is product-scoped, so it stays with the
  // product rather than in the cross-product security group.
  const security = topLevelSection(sidebarSource, 'Operations');
  assert.doesNotMatch(security, /slug: 'security\/evidence'/);
  const evidence = topLevelSection(sidebarSource, 'Registry Evidence');
  assert.match(evidence, /slug: 'security\/evidence'/);
});

test('publishes the Relay retirement decision without a current product lane', () => {
  const start = topLevelSection(sidebarSource, 'Start');
  assert.doesNotMatch(start, /slug: 'tutorials\//);
  assert.equal(topLevelSection(sidebarSource, 'Registry Relay'), null);
  assert.match(sidebarSource, /slug: 'decisions\/registry-relay-retirement-2026-10-03'/);
  assert.doesNotMatch(homepageSource, /publish-governed-sqlite-registry|query-relay-client/);
});

test('gives Registry Evidence a lane on both front doors without a retired Notary path', () => {
  assert.match(homepageSource, /\]\(start\/evidence-quickstart\/\)/);
  assert.match(homepageSource, /tutorials\/first-evidence-assertion/);
  assert.doesNotMatch(homepageSource, /Expose Notary|verify-claim-registry-api/);
});

// The BReg section follows the shape the Registry Evidence section proved: an
// overview, one first tutorial in the open, then each later phase behind the
// group it belongs to. A reader who has finished one phase finds the next one
// beside it, and a reader who has not is not shown its vocabulary yet.
test('keeps the BReg guide and references in one adoption path', () => {
  const breg = topLevelSection(sidebarSource, 'Base Registry Engine');
  assert.ok(breg, 'could not isolate the Base Registry Engine section');
  const groups = section('Base Registry Engine').items.filter((item) => item.items);
  const tasks = new Map(groups.flatMap((group) => group.items.map(({ slug }) => [slug, group.label])));
  assert.equal(tasks.get('configure/breg'), 'Design a register');
  assert.equal(tasks.get('configure/breg-access'), 'Control access');
  assert.equal(tasks.get('operate/breg-webhooks'), 'Connect other services');
  assert.equal(tasks.get('configure/breg-evidence'), 'Connect other services');
  assert.equal(tasks.get('configure/breg-external-projections'), 'Deploy and operate');
  assert.equal(tasks.get('reference/breg-configuration'), 'Reference');
  const slugs = [...breg.matchAll(/slug: '([^']+)'/g)].map((match) => match[1]);
  assert.equal(new Set(slugs).size, slugs.length, 'keep one route to each BReg task');

  // The homepage offers a choice and a single exercise. Deeper tasks belong in the product section.
  for (const slug of ['start/breg-quickstart', 'tutorials/first-breg']) {
    const escaped = slug.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    assert.match(
      homepageSource,
      new RegExp(`\\]\\(${escaped}/\\)`),
      `${slug} must be linked from the homepage`,
    );
  }
});

test('opens Evidence and BReg with one decision and one exercise each', () => {
  for (const [label, overview, exercise, followUp] of [
    ['Registry Evidence', 'start/evidence-quickstart', 'tutorials/first-evidence-assertion', 'connect-an-institution-source'],
    ['Base Registry Engine', 'start/breg-quickstart', 'tutorials/first-breg', 'review-breg-changes-in-casework'],
  ]) {
    const entries = section(label).items;
    assert.deepEqual(entries.filter((item) => item.slug).map((item) => item.slug), [overview, exercise]);
    const start = readFileSync(resolve(siteRoot, 'src/content/docs/' + overview + '.mdx'), 'utf8');
    assert.match(start, /^prev: false$/m, 'a product overview cannot inherit a different product as its previous page');
    assert.match(start, /^next: false$/m, 'the first exercise is already linked from the introduction');
    assert.ok(start.includes('](../../' + exercise + '/)'));
    assert.ok(start.includes('](../../tutorials/' + followUp + '/)'));
    const first = readFileSync(resolve(siteRoot, 'src/content/docs/' + exercise + '.mdx'), 'utf8');
    assert.match(first, /^next: false$/m, 'avoid sending readers to a competing sidebar destination');
  }
});

test('avoids competing next steps in Evidence and BReg tutorials', () => {
  for (const product of ['Registry Evidence', 'Base Registry Engine']) {
    const entries = [...topLevelSection(configSource, product).matchAll(/slug: '([^']+)'/g)].map((m) => m[1]);
    for (const [i, slug] of entries.entries()) {
      if (!slug.startsWith('tutorials/')) continue;
      const source = readFileSync(resolve(siteRoot, 'src/content/docs/' + slug + '.mdx'), 'utf8');
      const next = source.match(/^## Next\n+\[.+?\]\(([^)]+)\)/m)?.[1];
      if (!next || /^next: false$/m.test(source)) continue;
      const target = new URL(next, 'https://example.org/' + slug + '/').pathname;
      assert.equal(target, '/' + entries[i + 1] + '/', slug + ' points to two different next pages');
    }
  }
});

const devGuide = readFileSync(
  resolve(siteRoot, 'src/content/docs/configure/run-a-project-with-rstack-dev.mdx'), 'utf8',
);

test('one product runs from an installed starter through the first read and stop', () => {
  const first = devGuide.split('\n## ')[1];
  const commands = [...first.matchAll(/^```sh[^\n]*\n([\s\S]*?)\n```$/gm)]
    .map(([, body]) => body).join('\n');
  const project = commands.match(/^rstack breg init (\S+)$/m)?.[1];
  assert.ok(project);
  assertOrdered(commands, [
    'rstack breg init ' + project, 'cd ' + project, 'rstack dev check .',
    'rstack dev start .', 'rstack breg list contacts --as editor', 'rstack dev stop',
  ], 'local register');
  assert.doesNotMatch(commands, /path\/to\/registry-stack|\b(?:awk|jq)\b/);
  assert.match(first, /--clean/);
  assertOrdered(first, [
    'rstack dev status .', 'rstack dev status <run-id>', 'rstack dev token <run-id>',
  ], 'find the URL and credential file for that run');
});

test('Booking distinguishes a spent key from proof of an appointment', () => {
  const docs = resolve(siteRoot, 'src/content/docs/reference');
  const booking = readFileSync(resolve(docs, 'apis/registry-booking.mdx'), 'utf8');
  const client = readFileSync(resolve(docs, 'client-api.mdx'), 'utf8');
  assert.match(client, /apis\/registry-booking\/#recover-an-unknown-outcome/);
  const grants = booking.split('## Task grants')[1].split('\n## ')[0];
  assert.match(grants, /403\s+`?profile\.not-authorized/);
  const recovery = booking.split('## Recover an unknown outcome')[1].split('\n## ')[0];
  for (const token of ['410', 'idempotency.expired', '409', 'receipt.unresolved', 'externalReferenceIdentifier']) {
    assert.ok(recovery.includes(token), token);
  }
});

test('the BReg email example points to recovery with the original prepared request', () => {
  const tutorial = readFileSync(resolve(siteRoot, 'src/content/docs/tutorials/query-breg-client.mdx'), 'utf8');
  const change = tutorial.split('## Change an email with an Action')[1].split('\n## ')[0];
  assert.match(change, /breg-client-capabilities\/#recovery-after-a-restart/);
});

test('the shared installer guide authenticates assets and previews exact updates before activation', () => {
  const managedSetup = devGuide.split('## Install or update rstack\n')[1]?.split('\n## ')[0];
  assert.ok(managedSetup);
  assertOrdered(managedSetup, [
    '/operate/advanced/check-a-release/',
    'bash rstack-install.sh breg',
    'rstack components list',
    'rstack update --release <tag> --dry-run',
    'rstack update --release <tag>`',
    'rstack install breg',
  ], 'managed installation');
});

test('the release check leads from the signature to an installation of exactly the checked files', () => {
  const page = readFileSync(resolve(siteRoot, 'src/content/docs/operate/advanced/check-a-release.mdx'), 'utf8');
  const signer = readFileSync(resolve(siteRoot, '../../crates/registry-rstack/src/publisher.rs'), 'utf8');
  const [, identity] = signer.match(/SIGNER_IDENTITY: &str =\s*"([^"]+)"/);
  const [, issuer] = signer.match(/SIGNER_ISSUER: &str = "([^"]+)"/);
  assertOrdered(page, [
    '\n## 1. ', 'cosign',
    '\n## 2. ', 'SHA256SUMS', '-SHA256SUMS.sigstore.json', '-release-manifest.json', '-install.sh',
    '\n## 3. ', 'cosign verify-blob SHA256SUMS', '--bundle', identity, issuer,
    '\n## 4. ', 'sha256sum --check --strict --ignore-missing SHA256SUMS',
    '\n## 5. ', '--asset-dir "$PWD" breg', 'rstack --asset-dir "$PWD" update --release',
  ], 'release check');

  const version = workspacePackageVersion(readFileSync(resolve(siteRoot, '../../Cargo.toml'), 'utf8'));
  const products = JSON.parse(execFileSync('python3', ['-B', '-c', [
    'import json, sys, release_roster, rstack_components',
    'version = release_roster.parse_version(sys.argv[1])',
    'print(json.dumps({name: [*product["baseline"], *product["optional"]]',
    '  for name, product in rstack_components.PRODUCTS.items()',
    '  if name != "coordinator" or release_roster.coordinator_binaries_in_release(version)}))',
  ].join('\n'), version], { cwd: resolve(siteRoot, '../../release/scripts'), encoding: 'utf8' }));
  const documented = [...page.matchAll(/^\| `([^`]+)` \|/gm)].map(([, name]) => name);
  assert.deepEqual(documented.sort(), Object.keys(products).sort());
  for (const [name, programs] of Object.entries(products)) {
    const row = page.split('\n').find((line) => line.startsWith('| `' + name + '` |'));
    assert.ok(row, name);
    assert.deepEqual([...row.split('|')[2].matchAll(/`([^`]+)`/g)].map(([, program]) => program).sort(),
      programs.sort(), name);
  }
});

for (const [slug, product] of [
  ['first-breg', 'breg'],
  ['first-evidence-assertion', 'evidence'],
  ['first-casework', 'casework'],
  ['first-notifications', 'notifications'],
  ['publish-and-consume-discovery-index', 'discovery'],
]) {
  test(`${slug} offers verification before download and checks the installed component`, () => {
    const source = readFileSync(resolve(siteRoot, 'src/content/docs/tutorials/' + slug + '.mdx'), 'utf8');
    const [setup] = source.split(`rstack ${product} init`);
    assert.doesNotMatch(setup, /\]\(#start-/);
    if (product === 'notifications') {
      assert.match(setup, /latest release.*lists `notifications`/);
      assert.match(setup, /version picker/);
    } else {
      assert.match(setup, /0\.\d+ or later/);
    }
    if (['breg', 'evidence'].includes(product)) {
      const before = setup.split('curl -fsSLO')[0];
      assert.match(before, /0\.60 or later/);
      assert.match(before, /\/releases\/latest\)/);
      assert.match(before, /version (?:picker|selector)/i);
    }
    assertOrdered(setup, [
      '/operate/advanced/check-a-release/',
      'curl -fsSLO https://github.com/registrystack/registry-stack/releases/latest/download/rstack-install.sh &&',
      `bash rstack-install.sh ${product}`,
      `rstack install ${product}`,
      'PATH',
      `rstack ${product} --version`,
    ], product + ' first install');
  });
}

test('points existing Evidence projects to the starter README for their own register', () => {
  const page = readFileSync(resolve(siteRoot, 'src/content/docs/tutorials/first-evidence-assertion.mdx'), 'utf8');
  const path = 'products/evidence/examples/standalone/README.md';
  assert.ok(page.includes(path + '#use-your-own-register'));
  const source = readFileSync(resolve(siteRoot, '../../' + path), 'utf8')
    .split('## Use your own register')[1].split('\n## ')[0];
  for (const key of ['sourceMocks', 'askOnStart', '--template-dir', 'serve-source.py']) {
    assert.ok(source.includes(key), key);
  }
});

test('keeps the starter README commands usable with only rstack on PATH', () => {
  const breg = readFileSync(resolve(siteRoot, '../../products/breg/README.md'), 'utf8');
  const start = breg.split('## Start a development run')[1].split('\n## ')[0];
  assertOrdered(start, [
    'rstack breg init contacts', 'cd contacts', 'rstack dev start',
    'rstack breg list contacts --as editor', 'rstack breg list contacts --as foreign-editor',
    'rstack dev stop',
  ], 'managed BReg run');
  assert.doesNotMatch(start, /bregctl|rstack dev stop \S/);
  const evidence = readFileSync(resolve(siteRoot, '../../products/evidence/examples/standalone/README.md'), 'utf8');
  assert.doesNotMatch(evidence, /^(?:evidencectl|evidence) /m);
  assert.match(evidence, /^rstack evidence runtime authority activate /m);
});

test('each starter runs from its own directory with one terminal and no copied values', () => {
  const commands = (slug) => {
    const source = readFileSync(resolve(siteRoot, 'src/content/docs/tutorials/' + slug + '.mdx'), 'utf8');
    const { steps, errors } = readJourney(source);
    assert.deepEqual(errors, []);
    assert.ok(!steps.some(({ kind, background }) => background || ['edit', 'file', 'capture'].includes(kind)));
    assert.ok(source.includes('`rstack dev stop`'));
    return steps.filter(({ kind }) => kind === 'run').flatMap(({ code }) => code.split('\n'));
  };
  assert.deepEqual(commands('first-evidence-assertion'), [
    'rstack evidence init age-check',
    'cd age-check',
    'rstack dev start',
    'rstack evidence ask adult-status --subject minor --as caller',
    'rstack evidence ask adult-status --subject missing --as caller',
  ]);
  assert.deepEqual(commands('first-breg'), [
    'rstack breg init contacts',
    'cd contacts',
    'rstack dev start',
    'rstack breg list contacts --as editor',
    'rstack breg list contacts --as foreign-editor',
  ]);
});

// Both runtime products ask an adopter for infrastructure before they serve
// anything: PostgreSQL, a token issuer, and a signing process for Base Registry
// Engine; a Transit proxy, an identity provider, and durable audit storage for
// Registry Evidence. That is deployment planning, so it opens each product's
// Deploy group. It is not a first encounter, so Start carries none of it: a
// first visit meets the overview, the adoption paths, and the page that explains
// how the products fit together, and reaches every product through its own
// overview. The two retired Start seats redirect to the Deploy pages that replaced them.
test('keeps operating requirements in each product Deploy group, not in Start', () => {
  const start = topLevelSection(sidebarSource, 'Start');
  assert.ok(start, 'could not isolate Start');
  assert.deepEqual(
    [...start.matchAll(/slug: '([^']+)'/g)].map((match) => match[1]),
    ['start/adopt', 'start/concepts'],
  );

  const evidence = topLevelSection(sidebarSource, 'Registry Evidence');
  assertOrdered(
    evidence,
    [
      "label: 'Test and deploy'",
      "slug: 'tutorials/build-and-deploy-evidence-project'",
      "slug: 'operate/evidence-audit'",
    ],
    'Registry Evidence Test and deploy group',
  );
  // Base Registry Engine states its requirements at the top of Deploy and
  // serve, so that page opens its Deploy and operate group; the separate
  // requirements page it absorbed redirects there.
  const breg = topLevelSection(sidebarSource, 'Base Registry Engine');
  assertOrdered(
    breg,
    [
      "label: 'Deploy and operate'",
      "slug: 'operate/breg'",
      "slug: 'operate/breg-changes'",
    ],
    'Base Registry Engine Deploy and operate group',
  );
  for (const slug of ['explanation/how-evidence-works', 'operate/breg']) {
    assert.ok(hasDocForSlug(slug), `${slug} must be a published page`);
  }

  // Evidence's requirements page was absorbed by the one page that explains
  // how the product works.
  for (const retired of [
    'start/evaluate-evidence',
    'start/evaluate-breg',
    'operate/breg-requirements',
    'operate/evidence-requirements',
  ]) {
    assert.equal(hasDocForSlug(retired), false, `${retired} must not be a published page`);
    assert.doesNotMatch(sidebarSource, new RegExp(retired));
  }
  for (const route of ['/start/evaluate-evidence/', '/operate/evidence-requirements/']) {
    assert.match(
      configSource,
      new RegExp(`'${route.replaceAll('/', '\\/')}': internalRedirect\\('\\/explanation\\/how-evidence-works\\/'\\)`),
    );
  }
  assert.match(
    configSource,
    /'\/start\/evaluate-breg\/': internalRedirect\('\/operate\/breg\/'\)/,
  );
  assert.equal(bregRewriteRedirects((path) => path)['/operate/breg-requirements/'], '/operate/breg/');
});

test('both specimen verification pages lead to instructions for checking a PDF with its test root', () => {
  const render = readFileSync(resolve(siteRoot, 'src/content/docs/operate/registry-document-generation.mdx'), 'utf8');
  for (const file of ['verify.astro', 'verify.md.ts']) {
    const source = readFileSync(resolve(siteRoot, 'src/pages/examples/population-extract', file), 'utf8');
    const anchor = source.match(/operate\/registry-document-generation\/#([\w-]+)/)?.[1];
    assert.ok(anchor && headingSlugs(render).has(anchor), file + ' links to ' + anchor);
  }
  assert.match(render, /validate-seal\.py[^`]*--pdf \S+ --trust-root \S+test-root\.pem/);
});

test('provisioning guides install the standalone tools their commands invoke', () => {
  for (const product of ['adapter', 'documents']) {
    const page = readFileSync(resolve(siteRoot, 'src/content/docs/operate', product + '.mdx'), 'utf8');
    const provision = product + 'ctl provision';
    const before = page.slice(0, page.indexOf(provision));
    assert.ok(page.includes(provision));
    assert.ok(before.includes('bash ' + product + '-install.sh'));
    assert.doesNotMatch(before, /^rstack\b.*\binstall /m);
    assertOrdered(before, ['export PATH=', product + 'ctl --version'], product);
  }
});

test('operator installations offer publisher verification before executing downloaded files', () => {
  for (const name of ['adapter', 'breg', 'casework', 'documents', 'notifications', 'booking']) {
    const page = readFileSync(resolve(siteRoot, 'src/content/docs/operate', name + '.mdx'), 'utf8');
    const firstInstall = page.search(/^[ \t]*(?:curl .*\| bash|(?:\w+_ASSET_DIR=\S+ )?bash .*install\.sh)/m);
    assert.ok(firstInstall > 0, name + ' installer');
    assert.match(page.slice(0, firstInstall), /\/release\/VERIFY\.md/, name);
    assert.ok(page.includes(name.toUpperCase() + '_ASSET_DIR="$PWD" bash ' + name + '-install.sh'),
      name + ' can use verified local assets');
  }
});

test('links from client guides and product contracts reach their sections', () => {
  for (const file of [
    'crates/registry-stack-client-node/README.md',
    'crates/registry-stack-client-py/README.md',
    'products/evidence/reference/request-adapter/deployment-projects/CONFIG.md',
    'crates/registry-booking/src/auth.rs',
    'products/booking/contracts/security-invariant-matrix.yaml',
  ]) {
    const source = readFileSync(resolve(siteRoot, '../..', file), 'utf8');
    for (const [, slug, id] of source.matchAll(/https:\/\/docs\.registrystack\.org\/([\w/-]+)\/#([\w-]+)/g)) {
      const page = readFileSync(resolve(siteRoot, 'src/content/docs/' + slug + '.mdx'), 'utf8');
      assert.ok(headingSlugs(page).has(id) || page.includes('id="' + id + '"'), file + ' links to ' + slug + '#' + id);
    }
  }
});

test('retired pages take web and Markdown readers to a live task in the selected docset', () => {
  const rules = configSource.match(/const foldedPageMoves = \[([\s\S]*?)\n\];/)?.[0];
  const helper = configSource.match(/export function foldedPageRedirects[\s\S]*?^}/m)?.[0];
  assert.ok(rules && helper);
  const redirects = new Function(rules + '\n' + helper.replace(/^export /, '') +
    '\nreturn foldedPageRedirects((path) => "/dev" + path);')();
  assert.ok(configSource.includes('...foldedPageRedirects(internalRedirect)'));
  const consolidated = {
    'reference/bregctl-dev': 'configure/run-a-project-with-rstack-dev/',
    'tutorials/verify-a-registered-parent-with-opencrvs': 'tutorials/connect-an-institution-source/#what-evidence-needs-from-your-api',
    'tutorials/issue-a-birth-certificate-vc-from-opencrvs': 'tutorials/connect-an-institution-source/#what-evidence-needs-from-your-api',
    'tutorials/issue-immunization-evidence-from-dhis2': 'tutorials/connect-an-institution-source/#what-evidence-needs-from-your-api',
    'explanation/evidence-deployment-patterns': 'operate/evidence-audit/#production-configuration-decisions',
    'operate/advanced': 'operate/',
    'configure/casework-directory': 'operate/casework/#establish-directory-authority',
    'reference/apis': 'reference/#product-apis',
    'reference/itb-semic-evidence': 'reference/standards/#manifest-validation',
    'configure/module-conventions': 'start/adopt/#run-your-own-service',
    'explanation/where-authority-lives': 'security/#who-can-act',
  };
  for (const [slug, target] of Object.entries(consolidated)) {
    assert.equal(redirects['/' + slug + '/'], '/dev/' + target, slug);
  }
  for (const slug of [
    ...Object.keys(consolidated),
    'tutorials/return-a-governed-value',
    'tutorials/assert-a-role-bound-relationship',
    'tutorials/request-evidence-as-sd-jwt-vc',
    'tutorials/verify-an-assertion-as-a-consumer',
    'tutorials/manage-evidence-verifier-trust',
    'tutorials/evidence-from-breg',
    'tutorials/prove-an-evidence-project',
    'tutorials/preview-a-breg-service',
    'tutorials/extend-a-registry-with-a-module',
    'explanation/registry-modeling-patterns',
    'configure/breg-native-patterns',
    'reference/breg-odrl-export',
    'reference/bregctl-publicschema-wizard',
    'reference/bregctl-explain',
    'tutorials/send-registry-events-to-a-webhook',
  ]) {
    assert.equal(hasDocForSlug(slug), false, slug);
    const destination = redirects['/' + slug + '/'];
    assert.ok(destination?.startsWith('/dev/'), slug);
    assert.equal(redirects['/' + slug + '.md'], destination, slug);
    const target = new URL(destination, 'https://example.org');
    assert.ok(hasDocForSlug(target.pathname.slice(5, -1)), destination);
    assert.ok(!sidebarSource.includes("slug: '" + slug + "'"), slug);
  }
});

test('redirects each page the Base Registry Engine rewrite retired and its Markdown twin to one target', () => {
  assert.match(configSource, /\.\.\.bregRewriteRedirects\(internalRedirect\),/);
  const redirects = bregRewriteRedirects((path) => `/dev${path}`);
  const routes = Object.keys(redirects).filter((route) => route.endsWith('/'));
  assert.equal(routes.length, 14);
  for (const route of routes) {
    assert.equal(redirects[`${route.slice(0, -1)}.md`], redirects[route], route);
    assert.equal(hasDocForSlug(route.slice(1, -1)), false, `${route} must not be a published page`);
  }
  assert.equal(redirects['/explanation/governed-registry-actions.md'], '/dev/configure/breg-actions/');
  assert.equal(Object.keys(redirects).length, 2 * routes.length);
});

test('redirects each page the Evidence and Casework rewrite retired and its Markdown twin to one target', () => {
  for (const [route, target] of [
    ['/operate/evidence-requirements/', '/explanation/how-evidence-works/'],
    ['/tutorials/refuse-unsafe-evidence-requests/', '/tutorials/control-who-can-request-evidence/'],
    ['/configure/evidence/', '/tutorials/build-and-deploy-evidence-project/'],
    ['/reference/evidencectl/', '/reference/cli/evidencectl/'],
    ['/tutorials/issue-fhir-evidence-as-vcs/', '/tutorials/connect-an-institution-source/'],
    ['/explanation/integration-patterns/', '/start/concepts/'],
    ['/tutorials/run-oid4vci-interoperability-checks/', '/configure/evidence-oid4vci/'],
    ['/explanation/disclosure-modes-and-computed-answers/', '/explanation/how-evidence-works/'],
  ]) {
    const twin = `${route.slice(0, -1)}.md`;
    for (const path of [route, twin]) {
      const entry = `'${path}': internalRedirect('${target}'),`;
      assert.ok(configSource.includes(entry), `${entry} must be a redirect`);
    }
    assert.equal(hasDocForSlug(route.slice(1, -1)), false, `${route} must not be a published page`);
  }
});

test('redirects the retired Server webhook, history, and event pages to their merged pages', () => {
  assert.match(
    configSource,
    /'\/configure\/breg-webhooks\/': internalRedirect\('\/operate\/breg-webhooks\/'\)/,
  );
  assert.match(
    configSource,
    /'\/reference\/breg-history\/': internalRedirect\('\/reference\/breg-api\/'\)/,
  );
  assert.match(
    configSource,
    /'\/reference\/breg-events\/': internalRedirect\('\/reference\/breg-api\/'\)/,
  );
  for (const retired of [
    'configure/breg-webhooks',
    'reference/breg-history',
    'reference/breg-events',
  ]) {
    assert.equal(hasDocForSlug(retired), false, `${retired} must not be a published page`);
  }
});

test('redirects the retired deprecation policy page and its Markdown twin to the stability page', () => {
  assert.match(
    configSource,
    /'\/reference\/deprecation-policy\/': internalRedirect\('\/reference\/api-stability\/'\)/,
  );
  assert.match(
    configSource,
    /'\/reference\/deprecation-policy\.md': internalRedirect\('\/reference\/api-stability\/'\)/,
  );
  assert.equal(
    hasDocForSlug('reference/deprecation-policy'),
    false,
    'reference/deprecation-policy must not be a published page',
  );
  assert.ok(hasDocForSlug('reference/api-stability'), 'reference/api-stability must be a published page');
});

test('organizes Registry Evidence tasks without publishing the obsolete Relay composition', () => {
  const evidence = topLevelSection(sidebarSource, 'Registry Evidence');
  assertOrdered(
    evidence,
    [
      // The first hands-on tutorial sits beside the overview, so opening the
      // product section reveals both starting points.
      "slug: 'tutorials/first-evidence-assertion'",
      "label: 'Choose what to share'",
      "label: 'Call from an application'",
      "label: 'Connect a source'",
      "label: 'Test and deploy'",
      "label: 'Wallet delivery'",
      // Reference a reader opens with the deployment in front of them, so it
      // ends this section instead of starting a Reference lookup.
      "slug: 'reference/evidence-configuration'",
      "slug: 'reference/evidence-problems'",
      "slug: 'reference/apis/registry-evidence'",
      'evidenceOpenApiSidebarGroup,',
      // The wallet-facing supporting service's operations follow the Evidence
      // operations and never leave the Evidence section.
      'evidenceOid4vciOpenApiSidebarGroup',
      'evidenceOid4vpOpenApiSidebarGroup',
    ],
    'Registry Evidence task group',
  );
  assert.doesNotMatch(evidence, /label: 'Verify and trust'/);
  // Token issuance stays with the deployment's identity provider. The Evidence
  // consumer group is separate from provider authoring and wallet-delivery guidance.
  assert.doesNotMatch(evidence, /label: 'Verify as a relying party'/);
  // explanation/integration-patterns was retired: its composition rules live
  // on the cross-product concepts page and its same-key retry rules on the
  // client API reference.
  assert.equal(hasDocForSlug('explanation/integration-patterns'), false);
  assert.doesNotMatch(sidebarSource, /explanation\/integration-patterns/);
  assert.match(
    configSource,
    /'\/explanation\/integration-patterns\/': internalRedirect\('\/start\/concepts\/'\)/,
  );
  // Readers can find the model and permissions from the initial example.
  assert.equal(
    [...sidebarSource.matchAll(/slug: 'explanation\/how-evidence-works'/g)].length,
    1,
  );
  assertOrdered(
    evidence,
    [
      "slug: 'tutorials/first-evidence-assertion'",
      "slug: 'explanation/how-evidence-works'",
      "slug: 'tutorials/control-who-can-request-evidence'",
    ],
    'Registry Evidence tutorial order',
  );
  // The refusal tutorial was folded into the access-control tutorial.
  assert.equal(hasDocForSlug('tutorials/refuse-unsafe-evidence-requests'), false);
  assert.doesNotMatch(sidebarSource, /refuse-unsafe-evidence-requests/);
  assert.match(
    configSource,
    /'\/tutorials\/refuse-unsafe-evidence-requests\/': internalRedirect\('\/tutorials\/control-who-can-request-evidence\/'\)/,
  );
  assert.doesNotMatch(evidence, /first-run-with-solmara-lab|Relay-protected|over a Relay/);
  assert.equal(hasDocForSlug('tutorials/first-run-with-solmara-lab'), false);
  assert.ok(RETIRED_RELAY_ROUTES.includes('/tutorials/first-run-with-solmara-lab/'));
});

test('keeps the Casework journey in one product lane', () => {
  const casework = topLevelSection(sidebarSource, 'Registry Casework');
  assert.ok(casework, 'could not isolate the Registry Casework section');
  const slugs = [...casework.matchAll(/slug: '([^']+)'/g)].map((match) => match[1]);
  assert.deepEqual(slugs, [
    'start/casework',
    'tutorials/first-casework',
    'configure/casework',
    'configure/casework-completion-receivers',
    'configure/casework-task-hooks',
    'operate/casework',
    'operate/change-a-casework-package',
    'operate/casework-retention',
    'tutorials/review-breg-changes-in-casework',
    'reference/casework-configuration',
    'reference/casework-task-grants',
    'reference/apis/registry-casework',
    'reference/client-api',
    'security/casework',
  ]);
  assertOrdered(
    casework,
    [
      "slug: 'tutorials/first-casework'",
      "label: 'Author a policy'",
      "label: 'Deploy and operate'",
      "label: 'Compose'",
      "slug: 'reference/apis/registry-casework'",
    ],
    'Registry Casework',
  );
  for (const slug of slugs) {
    assert.ok(hasDocForSlug(slug), `${slug} must be reachable from the Casework journey`);
  }
  assert.match(casework, /caseworkOpenApiSidebarGroup,/);
});

// The Coordinator configuration reference has one seat, in the Coordinator
// lane, so a reader adopting the Coordinator never leaves it.
test('keeps the Coordinator journey in one product lane', () => {
  const coordinator = topLevelSection(sidebarSource, 'Registry Coordinator');
  assert.ok(coordinator, 'could not isolate the Registry Coordinator section');
  const slugs = [...coordinator.matchAll(/slug: '([^']+)'/g)].map((match) => match[1]);
  assert.deepEqual(slugs, [
    'start/coordinator',
    'tutorials/review-an-application-and-send-a-notice',
    'configure/coordinator',
    'operate/coordinator',
    'reference/coordinator-configuration',
    'reference/apis/registry-coordinator',
    'security/coordinator',
  ]);
  assert.deepEqual(slugs, productRoutes('registry-coordinator').map((route) => route.slice(1, -1)));
  assert.equal(
    [...sidebarSource.matchAll(/slug: 'reference\/coordinator-configuration'/g)].length,
    1,
  );
  assert.match(coordinator, /coordinatorOpenApiSidebarGroup,/);
});

// The Document Store's pages and its generated operations sit in one
// lane, so a reader adopting the Document Store never leaves it.
test('keeps the Document Store journey in one product lane', () => {
  const documents = topLevelSection(sidebarSource, 'Registry Document Store');
  assert.ok(documents, 'could not isolate the Registry Document Store section');
  const slugs = [...documents.matchAll(/slug: '([^']+)'/g)].map((match) => match[1]);
  assert.deepEqual(slugs, [
    'start/documents',
    'tutorials/first-documents',
    'operate/documents',
    'reference/documents-configuration',
    'reference/apis/registry-documents',
    'security/documents',
  ]);
  for (const slug of slugs) {
    assert.ok(hasDocForSlug(slug), `${slug} must be reachable from the Document Store journey`);
  }
  assert.equal(
    [...sidebarSource.matchAll(/slug: 'reference\/documents-configuration'/g)].length,
    1,
  );
  assert.match(documents, /documentsOpenApiSidebarGroup,/);
});

// The plugin maps every schema without its own group to one shared
// placeholder, so a product seat for that placeholder would show every
// product's operations. Each schema names its own created group instead, and
// the sidebar seats each group once.
test('seats each product OpenAPI schema in its own created group', () => {
  assert.match(configSource, /import starlightOpenAPI, \{ createOpenAPISidebarGroup \} from 'starlight-openapi'/);
  assert.doesNotMatch(sidebarSource, /openAPISidebarGroups/);
  for (const schema of apiSchemas) {
    assert.ok(schema.sidebar.group, `${schema.base} registers no sidebar group`);
  }
  assert.equal(new Set(apiSchemas.map((schema) => schema.sidebar.group)).size, apiSchemas.length);
  const seats = sidebar.flatMap((group) => group.items.filter((item) => openApiSidebarGroups.includes(item)));
  assert.equal(seats.length, apiSchemas.length);
  assert.equal(new Set(seats).size, seats.length);
});

// The glossary is a lookup a reader opens from a term, not a first encounter,
// so it ends Reference instead of opening Start.
test('ends Reference with the glossary', () => {
  const reference = section('Reference');
  assert.equal(reference.items.at(-1).slug, 'reference/glossary');
  assert.equal([...sidebarSource.matchAll(/slug: 'reference\/glossary'/g)].length, 1);
  const start = section('Start');
  assert.deepEqual(start.items.map((item) => item.slug ?? item.link), ['/', 'start/adopt', 'start/concepts']);
  assert.equal(
    reference.items.filter((item) => item.slug === 'reference/delivery-signing').length,
    1,
    'service authors can find the delivery contract in Reference',
  );
});

test('does not publish the retired pre-1.0 cutover page', () => {
  assert.equal(
    existsSync(resolve(siteRoot, 'src/content/docs/start/pre-1.0-cutover.mdx')),
    false,
  );
  assert.doesNotMatch(sidebarSource, /pre-1\.0-cutover/);
  assert.doesNotMatch(homepageSource, /pre-1\.0-cutover/);
});

// `start/quickstart` and `start/when-to-use` were product choosers: each told
// a reader which product answered their problem, which the homepage does too.
// Both are retired rather than repurposed, so their routes, which were
// published and so have readers holding links to them, land on the homepage,
// and so do the redirects that used to point at the chooser.
test('does not publish a product chooser beside the homepage', () => {
  for (const page of ['start/quickstart.mdx', 'start/when-to-use.mdx']) {
    assert.equal(existsSync(resolve(siteRoot, 'src/content/docs', page)), false, page);
  }
  assert.doesNotMatch(sidebarSource, /start\/(quickstart|when-to-use)/);
  assert.doesNotMatch(homepageSource, /start\/(quickstart|when-to-use)/);
  assert.match(configSource, /'\/start\/quickstart\/': internalRedirect\('\/'\)/);
  assert.match(configSource, /'\/start\/when-to-use\/': internalRedirect\('\/'\)/);
  assert.doesNotMatch(configSource, /internalRedirect\('\/start\/when-to-use\/'\)/);
});

test('every hand-authored sidebar slug resolves to a published documentation page', () => {
  const slugs = [...sidebarSource.matchAll(/slug: '([^']+)'/g)].map((match) => match[1]);
  const current = selectedDocset(parse(readFileSync(resolve(siteRoot, 'src/data/docsets.yaml'), 'utf8')), {});
  const missing = [...new Set(slugs)].filter((slug) => !isEntryGatedOut(slug, current) && !hasDocForSlug(slug));

  assert.deepEqual(missing, []);
});

// The inverse of the assertion above, and the one whose absence let three
// security seats disappear in 6a73ea65f without a single check going red.
// A seat that points nowhere breaks the build; a page that nothing points at
// breaks only the reader, silently.
test('every published page has a sidebar seat or a reasoned allowlist entry', () => {
  const seated = seatedSlugs();
  const orphans = publishedSlugs().filter(
    (slug) => !seated.has(slug) && !UNSEATED_PUBLISHED_PAGES.has(slug),
  );

  assert.deepEqual(
    orphans,
    [],
    'published pages the sidebar does not reach, so a reader finds them only by '
      + 'search or by already knowing the URL: '
      + `${orphans.join(', ')}. Give each one a seat in astro.config.mjs, or add it `
      + 'to UNSEATED_PUBLISHED_PAGES with the decision that keeps it published.',
  );
});

test('keeps the unseated-page allowlist free of stale entries', () => {
  const seated = seatedSlugs();
  const published = new Set(publishedSlugs());

  for (const [slug, reason] of UNSEATED_PUBLISHED_PAGES) {
    assert.ok(
      published.has(slug),
      `${slug} is allowlisted as unseated but is not a published page: drop the entry`,
    );
    assert.ok(
      !seated.has(slug),
      `${slug} now has a sidebar seat: drop its UNSEATED_PUBLISHED_PAGES entry`,
    );
    assert.ok(reason.trim().length > 0, `${slug} needs a reason, not an empty string`);
  }
});

test('legacy Relay entry points redirect to the retirement decision', () => {
  assert.match(configSource, /'\/start\/': internalRedirect\('\/'\)/);
  for (const retired of [
    '/products/registry-relay/',
    '/configure/relay/',
    '/operate/relay/',
    '/reference/relayctl/',
    '/spec/rs-pr-relay/',
    '/tutorials/publish-spreadsheet-secured-registry-api/',
  ]) {
    assert.ok(RETIRED_RELAY_ROUTES.includes(retired), `${retired} must remain redirected`);
  }
  assert.notEqual(RELAY_RETIREMENT, '/');
  assert.match(configSource, /buildRelayRetirementRedirects\(currentDocsetRedirect\)/);
  assert.match(configSource, /buildNotaryRetirementRedirects\(currentDocsetRedirect\)/);
});

// A redirect outranks a content page at the same route, so a retired route
// that a page still publishes would stop that page and its `.md` twin from
// rendering. The check reads the content tree as it is on disk, which after
// `npm run generate` includes the pulled product pages and the generated
// command reference.
test('retires no Relay route that a content page still publishes', () => {
  const redirects = buildRelayRetirementRedirects((target) => target);
  const shadowing = Object.keys(redirects).filter((source) => {
    const slug = source.replace(/\.md$/, '').replace(/^\/|\/$/g, '');
    return ['.mdx', '.md', '/index.mdx', '/index.md'].some((suffix) => (
      existsSync(resolve(siteRoot, 'src/content/docs', `${slug}${suffix}`))
    ));
  });
  assert.deepEqual(shadowing, []);
});

test('redirects every retired Relay page and its Markdown twin to the retirement decision', () => {
  const redirects = buildRelayRetirementRedirects((target) => target);
  const retiredPages = [
    // Hand-authored pages.
    '/configure/',
    '/configure/relay/',
    '/decisions/relay-v1-and-registryctl-retirement-2026-08-11/',
    '/explanation/governed-registry-publication/',
    '/explanation/relay-semantics-and-disclosure/',
    '/operate/relay/',
    '/reference/relayctl/',
    '/spec/rs-op-posture/',
    '/spec/rs-pr-relay/',
    '/spec/rs-pr-relayctl/',
    '/tutorials/first-run-with-solmara-lab/',
    '/tutorials/publish-governed-sqlite-registry/',
    '/tutorials/query-relay-client/',
    '/verify/',
    // Pulled product pages.
    '/products/registry-relay/',
    '/products/registry-relay/standards-alignment/',
    // Generated command reference for the `relay` and `relayctl` binaries.
    '/reference/cli/relay/',
    '/reference/cli/relay/check/',
    '/reference/cli/relay/healthcheck/',
    '/reference/cli/relay/serve/',
    '/reference/cli/relayctl/',
    '/reference/cli/relayctl/check/',
    '/reference/cli/relayctl/diff/',
    '/reference/cli/relayctl/generate/',
    '/reference/cli/relayctl/init/',
    '/reference/cli/relayctl/inspect/',
    '/reference/cli/relayctl/package/',
    '/reference/cli/relayctl/test/',
    '/reference/cli/relayctl/tooling/',
    '/reference/cli/relayctl/tooling/editor/',
    '/reference/cli/relayctl/tooling/language-server/',
    // Routes that already redirected to a Relay page.
    '/configure/oauth-client-credentials/',
    '/products/registry-relay/standards-assumptions/',
  ];

  for (const route of retiredPages) {
    assert.equal(redirects[route], RELAY_RETIREMENT, `${route} has no retirement redirect`);
    const twin = `${route.slice(0, -1)}.md`;
    assert.equal(redirects[twin], RELAY_RETIREMENT, `${twin} has no retirement redirect`);
  }
});

test('keeps source-assurance artifacts out of the adopter navigation', () => {
  assert.doesNotMatch(sidebarSource, /label: 'Journeys'|label: 'Source assurance'/);
  assert.doesNotMatch(sidebarSource, /slug: 'journeys/);
  assert.match(configSource, /'\/journeys\/': internalRedirect\('\/'\)/);
});

test('only Flow docsets redirect retired Coordinator pages and Markdown to installation guidance', () => {
  const retirement = '...coordinatorRetirementRedirects(selectedDocset, internalRedirect)';
  assert.ok(configSource.indexOf(retirement) > configSource.indexOf('...foldedPageRedirects(internalRedirect)'));
  for (const base of ['', '/dev', '/v/1.0.0']) {
    const local = (path) => base + path;
    const routesFor = (product) => coordinatorRetirementRedirects({ products: { [product]: {} } }, local);
    const redirects = routesFor('registry-flow');
    for (const route of [
      ...coordinatorPageRoutes,
      '/explanation/how-coordinator-works/',
      '/reference/apis/coordinator/',
      '/reference/apis/coordinator/operations/startrun/',
      '/reference/cli/coordinator/',
      '/reference/cli/coordinatorctl/',
      '/reference/cli/coordinatorctl/connection/add/',
    ]) {
      for (const source of [route, route.slice(0, -1) + '.md']) {
        assert.equal(redirects[source], local('/start/flow/#existing-coordinator-cases'), source);
      }
    }
    assert.equal(redirects['/start/flow/'], undefined);
    assert.deepEqual(routesFor('registry-coordinator'), {});
  }
});

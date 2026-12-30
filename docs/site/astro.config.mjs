// @ts-check
import { readFileSync } from 'node:fs';
import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';
import starlight from '@astrojs/starlight';
import starlightLlmsTxt from 'starlight-llms-txt';
import starlightOpenAPI, { createOpenAPISidebarGroup } from 'starlight-openapi';
import mermaid from 'astro-mermaid';
import remarkGfm from 'remark-gfm';
// Single source of truth for the machine-discovery pointer. Reused as the
// llms.txt `details` block so it can never drift from the header the per-page
// .md endpoint prepends (src/pages/[...slug].md.ts).
import { discoveryHeaderForBase } from './src/lib/page-markdown.ts';
import { cliReferenceSidebar } from './src/lib/cli-reference-sidebar.mjs';
import { withPageIndexRoute } from './src/lib/llms-index.mjs';
import { flattenSidebarGroups } from './src/lib/sidebar.mjs';
import { productNameRedirects } from './src/lib/product-name-redirects.mjs';
import { coordinatorRetirementRedirects } from './src/lib/coordinator-retirement-redirects.mjs';
import { buildNotaryRetirementRedirects } from './src/lib/notary-retirement-redirects.mjs';
import { buildRelayRetirementRedirects } from './src/lib/relay-retirement-redirects.mjs';
import {
  docsetPublishesBregOpenApi,
  docsetPublishesEvidenceOid4vciOpenApi,
  docsetPublishesEvidenceOid4vpOpenApi,
  docsetPublishesDocumentGenerationOpenApi,
} from './scripts/fetch-openapi.mjs';
import { omittedCliBinaries, productRoutes, remarkDocsetProducts } from './src/lib/docset-products.mjs';

// Marketing site that now owns the persuasion layer (the pitch). Old docs
// routes that migrated there redirect to these pages.
const marketing = 'https://registrystack.org';

// Product navigation is generated from src/data/repo-docs.yaml by
// scripts/generate-sidebar.mjs (run via `npm run generate`), so the menu is
// derived from the manifest's doc_type/nav_order and never drifts from it.
// Read it resiliently: a missing file (astro run without generating first)
// warns loudly and falls back to an empty product nav rather than failing the
// whole config; malformed JSON still throws.
function loadProductSidebar() {
  const path = new URL('./src/data/generated/sidebar.json', import.meta.url);
  try {
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch (error) {
    if (error && typeof error === 'object' && 'code' in error && error.code === 'ENOENT') {
      console.warn(
        '[sidebar] src/data/generated/sidebar.json missing; run `npm run generate`. Product nav will be empty.',
      );
      return [];
    }
    throw error;
  }
}

function loadDocsetsManifest() {
  const path = new URL('./src/data/generated/docsets.json', import.meta.url);
  return JSON.parse(readFileSync(path, 'utf8'));
}

/**
 * @param {{ current: string, released: string, docsets: Array<{ id: string, status: string, availability: string, path: string, products?: Record<string, unknown> }> }} docsets
 * @param {NodeJS.ProcessEnv} env
 */
export function resolveDocsetBuildContext(docsets, env = process.env) {
  const selectedId = env.DOCS_DOCSET || docsets.current;
  const selectedDocset = docsets.docsets.find((entry) => entry.id === selectedId);
  if (!selectedDocset) throw new Error(`selected docs docset "${selectedId}" not found`);

  const base = env.DOCS_BASE || undefined;
  const basePath = base?.replace(/\/$/, '');
  const isArchivedBuild = selectedDocset.status === 'archived';
  const isReleasedArchiveBuild =
    isArchivedBuild && env.DOCS_RELEASED_ARCHIVE === 'true';
  const isHistoricalArchiveBuild =
    isArchivedBuild && !isReleasedArchiveBuild && selectedDocset.id !== docsets.released;
  const isSearchExcludedBuild =
    isHistoricalArchiveBuild || selectedDocset.availability === 'unreleased';
  const hasCasework = Boolean(selectedDocset.products?.['registry-casework']);
  const hasBooking = Boolean(selectedDocset.products?.['registry-booking']);
  const hasDocumentGeneration = Boolean(selectedDocset.products?.['registry-document-generation']);
  const hasNotifications = Boolean(selectedDocset.products?.['registry-notifications']);
  const hasBregServices = Boolean(selectedDocset.products?.['registry-breg-services']);
  const hasCoordinator = Boolean(selectedDocset.products?.['registry-coordinator']);
  const hasDocuments = Boolean(selectedDocset.products?.['registry-documents']);
  const hasAdapter = Boolean(selectedDocset.products?.['registry-adapter']);
  const currentDocset = docsets.docsets.find((entry) => entry.id === docsets.current);
  if (!currentDocset) throw new Error(`current docs docset "${docsets.current}" not found`);
  const currentHasNotifications = Boolean(currentDocset.products?.['registry-notifications']);
  const currentHasCoordinator = Boolean(currentDocset.products?.['registry-coordinator']);
  const currentHasDocuments = Boolean(currentDocset.products?.['registry-documents']);
  /** @param {string} path */
  const internalRedirect = (path) => basePath ? `${basePath}${path}` : path;
  /** @param {string} path */
  const currentDocsetRedirect = (path) =>
    isArchivedBuild
      ? `https://docs.registrystack.org${currentDocset.path.replace(/\/$/, '')}${path}`
      : internalRedirect(path);

  return {
    base,
    basePath,
    isArchivedBuild,
    isReleasedArchiveBuild,
    isHistoricalArchiveBuild,
    isSearchExcludedBuild,
    hasCasework,
    hasBooking,
    hasDocumentGeneration,
    hasNotifications,
    hasBregServices,
    hasCoordinator,
    hasDocuments,
    hasAdapter,
    currentHasNotifications,
    currentHasCoordinator,
    currentHasDocuments,
    selectedDocset,
    internalRedirect,
    currentDocsetRedirect,
  };
}

const docsetsManifest = loadDocsetsManifest();
const {
  base,
  isSearchExcludedBuild,
  hasCasework,
  hasBooking,
  hasDocumentGeneration,
  hasNotifications,
  hasBregServices,
  hasCoordinator,
  hasDocuments,
  hasAdapter,
  currentHasNotifications,
  currentHasCoordinator,
  currentHasDocuments,
  selectedDocset,
  internalRedirect,
  currentDocsetRedirect,
} = resolveDocsetBuildContext(docsetsManifest);
const hasBregOpenApi = docsetPublishesBregOpenApi(selectedDocset, docsetsManifest.current);
const hasEvidenceOid4vciOpenApi = docsetPublishesEvidenceOid4vciOpenApi(selectedDocset, docsetsManifest.current);
const hasEvidenceOid4vpOpenApi = docsetPublishesEvidenceOid4vpOpenApi(selectedDocset, docsetsManifest.current);
const hasDocumentGenerationOpenApi = docsetPublishesDocumentGenerationOpenApi(selectedDocset, docsetsManifest.current);
const hasDiscovery = Boolean(selectedDocset.products?.['registry-discovery']);
const productSidebar = loadProductSidebar();

// Lift a generated per-product group to the top level of the sidebar.
// Fails the build loudly if the generator's labels change, so the nav can
// never silently lose a product section.
/** @param {string} label */
function generatedProduct(label) {
  const group = productSidebar.find((/** @type {{ label: string }} */ entry) => entry.label === label);
  if (!group) throw new Error(`generated sidebar group "${label}" not found`);
  return group;
}

// A product absent from this docset's generated sidebar (a product newer than
// an archived docset) yields no group instead of failing the build.
/** @param {string} label */
function optionalGeneratedProduct(label) {
  return productSidebar.find((/** @type {{ label: string }} */ entry) => entry.label === label) ?? null;
}
const disabledSitemap = {
  name: '@astrojs/sitemap',
  hooks: {},
};
// Each product's operations fill their own createOpenAPISidebarGroup()
// placeholder, seated in that product's group. The plugin's shared
// openAPISidebarGroups placeholder receives every schema without a group, so
// a seat for it would show every product's operations under one product.
const evidenceOpenApiSidebarGroup = createOpenAPISidebarGroup();
const evidenceOpenApiSchema = {
  base: 'reference/apis/evidence',
  schema: './openapi/registry-evidence.render.openapi.json',
  sidebar: {
    group: evidenceOpenApiSidebarGroup,
    label: 'API operations',
    collapsed: true,
    operations: { labels: /** @type {'path'} */ ('path'), badges: true },
  },
};
// The wallet-facing OID4VCI supporting service publishes its own document.
// scripts/fetch-openapi.mjs fetches it for the current docset and release
// docsets from v0.20.0, and the same test decides whether this build renders it.
const evidenceOid4vciOpenApiSidebarGroup = createOpenAPISidebarGroup();
const evidenceOid4vciOpenApiSchema = {
  base: 'reference/apis/evidence-oid4vci',
  schema: './openapi/registry-evidence-oid4vci.render.openapi.json',
  sidebar: {
    group: evidenceOid4vciOpenApiSidebarGroup,
    label: 'API operations (wallet delivery)',
    collapsed: true,
    operations: { labels: /** @type {'path'} */ ('path'), badges: true },
  },
};
// The OpenID4VP verifier front end publishes its own document, fetched and
// gated like the OID4VCI one.
const evidenceOid4vpOpenApiSidebarGroup = createOpenAPISidebarGroup();
const evidenceOid4vpOpenApiSchema = {
  base: 'reference/apis/evidence-oid4vp',
  schema: './openapi/registry-evidence-oid4vp.render.openapi.json',
  sidebar: {
    group: evidenceOid4vpOpenApiSidebarGroup,
    label: 'API operations (wallet presentation)',
    collapsed: true,
    operations: { labels: /** @type {'path'} */ ('path'), badges: true },
  },
};
const caseworkOpenApiSidebarGroup = createOpenAPISidebarGroup();
const caseworkOpenApiSchema = {
  base: 'reference/apis/casework',
  schema: './openapi/registry-casework.render.openapi.json',
  sidebar: {
    group: caseworkOpenApiSidebarGroup,
    label: 'API operations',
    collapsed: true,
    operations: { labels: /** @type {'path'} */ ('path'), badges: true },
  },
};
const bookingOpenApiSidebarGroup = createOpenAPISidebarGroup();
const bookingOpenApiSchema = {
  base: 'reference/apis/booking',
  schema: './openapi/registry-booking.render.openapi.json',
  sidebar: {
    group: bookingOpenApiSidebarGroup,
    label: 'API operations',
    collapsed: true,
    operations: { labels: /** @type {'path'} */ ('path'), badges: true },
  },
};
// The Booking and Document Generation pages are gated out of the docs collection of a
// docset that does not publish the product (src/lib/docset-products.mjs), so
// their routes and Markdown twins redirect to the current docset, which
// publishes both.
const bookingRoutes = productRoutes('registry-booking');
/**
 * @param {boolean} hasBooking
 * @param {(path: string) => string} currentDocsetRedirect
 */
export function bookingRedirects(hasBooking, currentDocsetRedirect) {
  if (hasBooking) return {};
  return Object.fromEntries(bookingRoutes.flatMap((route) => [
    [route, currentDocsetRedirect(route)],
    [`${route.slice(0, -1)}.md`, currentDocsetRedirect(route)],
  ]));
}
const documentGenerationRoutes = productRoutes('registry-document-generation');
/**
 * @param {boolean} hasDocumentGeneration
 * @param {(path: string) => string} currentDocsetRedirect
 */
export function documentGenerationRedirects(hasDocumentGeneration, currentDocsetRedirect) {
  if (hasDocumentGeneration) return {};
  return Object.fromEntries(documentGenerationRoutes.flatMap((route) => [
    [route, currentDocsetRedirect(route)],
    [`${route.slice(0, -1)}.md`, currentDocsetRedirect(route)],
  ]));
}
// The Registry Adapter pages follow the Booking and Document Generation rule: the
// current docset publishes them, so a docset without them redirects each
// route to the same route of the current docset.
const adapterRoutes = productRoutes('registry-adapter');
/**
 * @param {boolean} hasAdapter
 * @param {(path: string) => string} currentDocsetRedirect
 */
export function adapterRedirects(hasAdapter, currentDocsetRedirect) {
  if (hasAdapter) return {};
  return Object.fromEntries(adapterRoutes.flatMap((route) => [
    [route, currentDocsetRedirect(route)],
    [`${route.slice(0, -1)}.md`, currentDocsetRedirect(route)],
  ]));
}
const notificationsOpenApiSidebarGroup = createOpenAPISidebarGroup();
const notificationsOpenApiSchema = {
  base: 'reference/apis/notifications',
  schema: './openapi/registry-notifications.render.openapi.json',
  sidebar: {
    group: notificationsOpenApiSidebarGroup,
    label: 'API operations',
    collapsed: true,
    operations: { labels: /** @type {'path'} */ ('path'), badges: true },
  },
};
// The Notifications pages are gated out of the docs collection of a docset that
// does not publish Notifications (src/lib/docset-products.mjs), so their routes
// redirect instead. While the current docset does not publish Notifications
// either, there is no Notifications page to send a reader to, so every route lands
// on the current docset's home page rather than on itself.
const notificationsRoutes = productRoutes('registry-notifications');
/**
 * @param {boolean} hasNotifications
 * @param {boolean} currentHasNotifications
 * @param {(path: string) => string} currentDocsetRedirect
 */
export function notificationsRedirects(hasNotifications, currentHasNotifications, currentDocsetRedirect) {
  if (hasNotifications) return {};
  return Object.fromEntries(notificationsRoutes.flatMap((route) => {
    const target = currentDocsetRedirect(currentHasNotifications ? route : '/');
    return [
      [route, target],
      [`${route.slice(0, -1)}.md`, target],
    ];
  }));
}
// A registry's API is compiled from its project, so the site renders the
// facility template's compiled document as an example. scripts/fetch-openapi.mjs
// fetches it for the current docset and release docsets from v0.42.0, and the
// same test decides whether this build renders it.
const bregOpenApiSidebarGroup = createOpenAPISidebarGroup();
const bregOpenApiSchema = {
  base: 'reference/apis/breg',
  schema: './openapi/registry-breg.render.openapi.json',
  sidebar: {
    group: bregOpenApiSidebarGroup,
    label: 'API operations (facility template)',
    collapsed: true,
    operations: { labels: /** @type {'path'} */ ('path'), badges: true },
  },
};
const coordinatorOpenApiSidebarGroup = createOpenAPISidebarGroup();
const coordinatorOpenApiSchema = {
  base: 'reference/apis/coordinator',
  schema: './openapi/registry-coordinator.render.openapi.json',
  sidebar: {
    group: coordinatorOpenApiSidebarGroup,
    label: 'API operations',
    collapsed: true,
    operations: { labels: /** @type {'path'} */ ('path'), badges: true },
  },
};
const discoveryOpenApiSidebarGroup = createOpenAPISidebarGroup();
const discoveryOpenApiSchema = {
  base: 'reference/apis/discovery',
  schema: './openapi/registry-discovery.render.openapi.json',
  sidebar: {
    group: discoveryOpenApiSidebarGroup,
    label: 'API operations',
    collapsed: true,
    operations: { labels: /** @type {'path'} */ ('path'), badges: true },
  },
};
const documentGenerationOpenApiSidebarGroup = createOpenAPISidebarGroup();
const documentGenerationOpenApiSchema = {
  base: 'reference/apis/document-generation',
  schema: './openapi/registry-document-generation.render.openapi.json',
  sidebar: {
    group: documentGenerationOpenApiSidebarGroup,
    label: 'API operations',
    collapsed: true,
    operations: { labels: /** @type {'path'} */ ('path'), badges: true },
  },
};
// The Coordinator pages follow the Notifications rule: a docset that does not
// publish the Coordinator gates its pages out and redirects their routes, to
// the same route of the current docset when that docset publishes the
// Coordinator and to its home page otherwise.
const coordinatorRoutes = productRoutes('registry-coordinator');
/**
 * @param {boolean} hasCoordinator
 * @param {boolean} currentHasCoordinator
 * @param {(path: string) => string} currentDocsetRedirect
 */
export function coordinatorRedirects(hasCoordinator, currentHasCoordinator, currentDocsetRedirect) {
  if (hasCoordinator) return {};
  return Object.fromEntries(coordinatorRoutes.flatMap((route) => {
    const target = currentDocsetRedirect(currentHasCoordinator ? route : '/');
    return [
      [route, target],
      [`${route.slice(0, -1)}.md`, target],
    ];
  }));
}
const documentsOpenApiSidebarGroup = createOpenAPISidebarGroup();
const documentsOpenApiSchema = {
  base: 'reference/apis/documents',
  schema: './openapi/registry-documents.render.openapi.json',
  sidebar: {
    group: documentsOpenApiSidebarGroup,
    label: 'API operations',
    collapsed: true,
    operations: { labels: /** @type {'path'} */ ('path'), badges: true },
  },
};
// The Document Store pages follow the same rule as the Coordinator pages.
const documentsRoutes = productRoutes('registry-documents');
/**
 * @param {boolean} hasDocuments
 * @param {boolean} currentHasDocuments
 * @param {(path: string) => string} currentDocsetRedirect
 */
export function documentsRedirects(hasDocuments, currentHasDocuments, currentDocsetRedirect) {
  if (hasDocuments) return {};
  return Object.fromEntries(documentsRoutes.flatMap((route) => {
    const target = currentDocsetRedirect(currentHasDocuments ? route : '/');
    return [
      [route, target],
      [`${route.slice(0, -1)}.md`, target],
    ];
  }));
}
const caseworkRoutes = [
  '/start/casework/',
  '/tutorials/first-casework/',
  '/tutorials/review-breg-changes-in-casework/',
  '/configure/casework/',
  '/configure/casework-completion-receivers/',
  '/configure/casework-task-hooks/',
  '/operate/casework/',
  '/operate/change-a-casework-package/',
  '/operate/casework-retention/',
  '/reference/casework-configuration/',
  '/reference/casework-task-grants/',
  '/reference/apis/registry-casework/',
  '/security/casework/',
];

/**
 * @param {boolean} hasCasework
 * @param {(path: string) => string} currentDocsetRedirect
 */
export function caseworkRedirects(hasCasework, currentDocsetRedirect) {
  if (hasCasework) return {};
  return Object.fromEntries(caseworkRoutes.flatMap((route) => [
    [route, currentDocsetRedirect(route)],
    [`${route.slice(0, -1)}.md`, currentDocsetRedirect(route)],
  ]));
}

// The Base Registry Engine docs rewrite moved or folded these pages into the
// pages that now carry their content. The Actions page is named after what it
// declares, and field encryption is a thing an author does to a project, so
// both sit in the Author group.
const bregRewriteMoves = [
  ['/configure/breg-change-control/', '/configure/breg-actions/'],
  ['/explanation/breg-field-encryption/', '/configure/breg-field-encryption/'],
  ['/tutorials/review-registry-changes/', '/tutorials/change-a-registry-with-an-action/'],
  ['/tutorials/build-a-breg-production-candidate/', '/operate/breg/'],
  ['/tutorials/first-citizen-mcp/', '/configure/citizen-chat-assistant/'],
  ['/tutorials/deploy-evidence-from-breg/', '/configure/breg-evidence/'],
  ['/explanation/governed-registry-actions/', '/configure/breg-actions/'],
  ['/explanation/native-field-patterns/', '/configure/breg/'],
  ['/explanation/breg-statistical-datasets/', '/configure/breg-statistics/'],
  ['/explanation/membership-read-boundaries/', '/configure/breg-access/'],
  ['/explanation/deriving-a-registry-from-a-model/', '/tutorials/derive-a-registry-from-publicschema/'],
  ['/explanation/openfn-adaptors/', '/start/concepts/'],
  ['/operate/breg-requirements/', '/operate/breg/'],
  ['/operate/breg-mcp/', '/configure/citizen-chat-assistant/'],
];

/**
 * @param {(path: string) => string} internalRedirect
 */
export function bregRewriteRedirects(internalRedirect) {
  return Object.fromEntries(bregRewriteMoves.flatMap(([route, target]) => [
    [route, internalRedirect(target)],
    [`${route.slice(0, -1)}.md`, internalRedirect(target)],
  ]));
}

// Pages folded into the page that now carries their facts. Each product's
// model page is part of its overview, the specification pages are replaced by
// the reference, security, and architecture pages that state the same facts,
// and both retirement records share one page.
const foldedPageMoves = [
  ['/reference/bregctl-dev/', '/configure/run-a-project-with-rstack-dev/'],
  ['/tutorials/verify-a-registered-parent-with-opencrvs/', '/tutorials/connect-an-institution-source/#what-evidence-needs-from-your-api'],
  ['/tutorials/issue-a-birth-certificate-vc-from-opencrvs/', '/tutorials/connect-an-institution-source/#what-evidence-needs-from-your-api'],
  ['/tutorials/issue-immunization-evidence-from-dhis2/', '/tutorials/connect-an-institution-source/#what-evidence-needs-from-your-api'],
  ['/operate/advanced/', '/operate/'],
  ['/configure/casework-directory/', '/operate/casework/#establish-directory-authority'],
  ['/reference/apis/', '/reference/#product-apis'],
  ['/reference/itb-semic-evidence/', '/reference/standards/#manifest-validation'],
  ['/configure/module-conventions/', '/start/adopt/#run-your-own-service'],
  ['/explanation/where-authority-lives/', '/security/#who-can-act'],
  ['/tutorials/return-a-governed-value/', '/tutorials/control-who-can-request-evidence/#check-the-allowed-regions'],
  ['/tutorials/assert-a-role-bound-relationship/', '/explanation/how-evidence-works/#how-does-evidence-distinguish-subject-roles'],
  ['/tutorials/request-evidence-as-sd-jwt-vc/', '/configure/enable-sd-jwt-vc/#permit-the-representation'],
  ['/tutorials/verify-an-assertion-as-a-consumer/', '/tutorials/request-evidence-from-an-application/#replay-the-decision-offline'],
  ['/tutorials/manage-evidence-verifier-trust/', '/configure/verify-an-evidence-answer/#trust-the-providers-keys'],
  ['/tutorials/evidence-from-breg/', '/configure/breg-evidence/#try-the-example'],
  ['/tutorials/prove-an-evidence-project/', '/tutorials/build-and-deploy-evidence-project/#test-the-age-rule'],
  ['/tutorials/preview-a-breg-service/', '/configure/run-a-project-with-rstack-dev/#preview-a-browser-service'],
  ['/tutorials/extend-a-registry-with-a-module/', '/configure/breg/#extend-a-record-type-with-a-module'],
  ['/explanation/registry-modeling-patterns/', '/configure/breg/#declare-record-types'],
  ['/configure/breg-native-patterns/', '/configure/breg/#check-field-values'],
  ['/reference/breg-odrl-export/', '/configure/breg-access/#export-read-permissions-as-odrl'],
  ['/reference/bregctl-publicschema-wizard/', '/tutorials/derive-a-registry-from-publicschema/#choose-fields-at-the-prompt'],
  ['/reference/bregctl-explain/', '/configure/breg-journeys/#explain-what-the-compiler-derived'],
  ['/tutorials/send-registry-events-to-a-webhook/', '/operate/breg-webhooks/#build-the-receiver-against-a-sample'],
  ['/explanation/how-casework-works/', '/start/casework/'],
  ['/explanation/how-coordinator-works/', '/start/coordinator/'],
  ['/explanation/how-messaging-works/', '/start/notifications/'],
  ['/explanation/how-scheduling-works/', '/start/booking/'],
  ['/explanation/discovery-as-an-index/', '/start/discovery/'],
  ['/explanation/render-determinism/', '/start/registry-document-generation/'],
  ['/explanation/evidence-deployment-patterns/', '/operate/evidence-audit/#production-configuration-decisions'],
  ['/explanation/records-stay-home/', '/start/concepts/'],
  ['/explanation/trusted-context-constraints/', '/explanation/where-each-rule-lives/'],
  ['/map/boundaries-and-map/', '/explanation/architecture/'],
  ['/generated-artifacts/', '/reference/'],
  ['/security/self-assessment/', '/security/'],
  ['/spec/', '/reference/'],
  ['/spec/rs-doc/', '/reference/'],
  ['/spec/rs-terms/', '/reference/glossary/'],
  ['/spec/rs-arc-g/', '/explanation/architecture/'],
  ['/spec/rs-pr-evidence/', '/reference/apis/registry-evidence/'],
  ['/spec/rs-sec-g/', '/security/'],
  ['/spec/rs-dm-manifest/', '/products/registry-manifest/reference/'],
  ['/decisions/notary-retirement-2026-08-03/', '/decisions/registry-relay-retirement-2026-10-03/'],
  [
    '/products/registry-evidence/source-credential-rotation/',
    '/operate/advanced/rotate-credentials-and-trust/',
  ],
];

/**
 * @param {(path: string) => string} internalRedirect
 */
export function foldedPageRedirects(internalRedirect) {
  return Object.fromEntries(foldedPageMoves.flatMap(([route, target]) => [
    [route, internalRedirect(target)],
    [`${route.slice(0, -1)}.md`, internalRedirect(target)],
  ]));
}

export default defineConfig({
  site: 'https://docs.registrystack.org',
  base,
  trailingSlash: 'always',
  // OpenAPI pages repeat millions of scoped elements across both archive trees.
  // Reuse class attributes to keep the bundle within the extraction limit.
  scopedStyleStrategy: 'class',
  markdown: {
    // remarkDocsetProducts keeps or removes the <DocsetProduct> regions of
    // shared MDX pages for the products this docset publishes.
    remarkPlugins: [remarkGfm, remarkDocsetProducts(selectedDocset)],
  },
  // Redirects for content that moved in the docs/marketing split (Wave 4).
  // External redirects (to marketing) absorb the migrated persuasion pages;
  // internal redirects map the retired /projects/* and /capabilities/* routes
  // to their new homes so old links and search results keep resolving.
  redirects: {
    ...buildNotaryRetirementRedirects(currentDocsetRedirect),
    ...buildRelayRetirementRedirects(currentDocsetRedirect),
    ...caseworkRedirects(hasCasework, currentDocsetRedirect),
    ...bookingRedirects(hasBooking, currentDocsetRedirect),
    ...documentGenerationRedirects(hasDocumentGeneration, currentDocsetRedirect),
    ...notificationsRedirects(hasNotifications, currentHasNotifications, currentDocsetRedirect),
    ...coordinatorRedirects(hasCoordinator, currentHasCoordinator, currentDocsetRedirect),
    ...documentsRedirects(hasDocuments, currentHasDocuments, currentDocsetRedirect),
    ...adapterRedirects(hasAdapter, currentDocsetRedirect),
    '/start/': internalRedirect('/'),
    '/start/see-it-live/': internalRedirect('/'),
    '/explanation/publishing-pipeline/': internalRedirect('/products/registry-manifest/'),
    '/explanation/publishing-pipeline.md': internalRedirect('/products/registry-manifest/'),
    // Retired product choosers. The homepage chooses between the products, so
    // both the second chooser and the one that outlived it land there.
    '/start/quickstart/': internalRedirect('/'),
    '/start/when-to-use/': internalRedirect('/'),
    '/explanation/trust-posture-and-security-guarantees/': internalRedirect('/security/'),
    '/reference/security-self-assessment/': internalRedirect('/security/'),
    '/reference/openssf-evidence/': internalRedirect('/security/openssf-evidence/'),
    // Webhook binding is an operator task with its own page; history reads
    // and the event reference are sections of the API reference page.
    '/configure/breg-webhooks/': internalRedirect('/operate/breg-webhooks/'),
    '/reference/breg-history/': internalRedirect('/reference/breg-api/'),
    '/reference/breg-events/': internalRedirect('/reference/breg-api/'),
    // The operating-requirements pages moved from Start into each product's
    // Deploy group; a first visit chooses a product before it plans a deployment.
    // Evidence's requirements page was then absorbed by the one page that
    // explains how the product works, and the refusal tutorial was folded
    // into the access-control tutorial that follows it.
    '/start/evaluate-evidence/': internalRedirect('/explanation/how-evidence-works/'),
    '/operate/evidence-requirements/': internalRedirect('/explanation/how-evidence-works/'),
    '/operate/evidence-requirements.md': internalRedirect('/explanation/how-evidence-works/'),
    '/tutorials/refuse-unsafe-evidence-requests/': internalRedirect('/tutorials/control-who-can-request-evidence/'),
    '/tutorials/refuse-unsafe-evidence-requests.md': internalRedirect('/tutorials/control-who-can-request-evidence/'),
    // The deployment-configuration page and the evidencectl workflow page
    // were absorbed by the build-and-deploy tutorial and the generated CLI
    // reference: the tool introduces each noun once, where it is used.
    '/configure/evidence/': internalRedirect('/tutorials/build-and-deploy-evidence-project/'),
    '/configure/evidence.md': internalRedirect('/tutorials/build-and-deploy-evidence-project/'),
    '/reference/evidencectl/': internalRedirect('/reference/cli/evidencectl/'),
    '/reference/evidencectl.md': internalRedirect('/reference/cli/evidencectl/'),
    '/start/evaluate-breg/': internalRedirect('/operate/breg/'),
    ...bregRewriteRedirects(internalRedirect),
    ...foldedPageRedirects(internalRedirect),
    // A retired alias also appears in foldedPageRedirects for older docsets.
    ...productNameRedirects(selectedDocset, internalRedirect),
    ...coordinatorRetirementRedirects(selectedDocset, internalRedirect),
    // One client package documents the retained namespaces in one reference.
    '/reference/breg-client-api/': internalRedirect('/reference/client-api/'),
    // The deprecation rules are a section of the one stability promise page.
    '/reference/deprecation-policy/': internalRedirect('/reference/api-stability/'),
    '/reference/deprecation-policy.md': internalRedirect('/reference/api-stability/'),
    // Retired pages keep old links useful by sending readers to a supported
    // task or reference page.
    '/journeys/': internalRedirect('/'),
    '/journeys/spreadsheet-protected-api/': internalRedirect('/decisions/registry-relay-retirement-2026-10-03/'),
    '/journeys/instance-openapi/': internalRedirect('/reference/#product-apis'),
    '/journeys/bounded-http/': internalRedirect('/decisions/registry-relay-retirement-2026-10-03/'),
    '/journeys/bounded-multi-call-script/': internalRedirect('/decisions/registry-relay-retirement-2026-10-03/'),
    '/journeys/exact-snapshot/': internalRedirect('/decisions/registry-relay-retirement-2026-10-03/'),
    '/journeys/product-input-lifecycle/': internalRedirect('/decisions/registry-relay-retirement-2026-10-03/'),
    // Retired first-call and source-review routes enter the supported local path.
    '/start/your-first-call/': internalRedirect('/decisions/registry-relay-retirement-2026-10-03/'),
    '/start/test-current-source-revision/': internalRedirect('/'),
    // Retired lab tutorials land on the homepage or the Relay retirement record.
    '/tutorials/first-run-with-registry-lab/': internalRedirect('/'),
    '/tutorials/query-a-spatial-registry-from-qgis/': internalRedirect('/start/breg-quickstart/'),
    '/tutorials/review-a-dhis2-evidence-source/': internalRedirect('/tutorials/connect-an-institution-source/'),
    // The FHIR credential tutorial became the worked example of connecting an institution API.
    '/tutorials/issue-fhir-evidence-as-vcs/': internalRedirect('/tutorials/connect-an-institution-source/'),
    '/tutorials/issue-fhir-evidence-as-vcs.md': internalRedirect('/tutorials/connect-an-institution-source/'),
    // The wallet interoperability checks are one section of the wallet delivery page.
    '/tutorials/run-oid4vci-interoperability-checks/': internalRedirect('/configure/evidence-oid4vci/'),
    '/tutorials/run-oid4vci-interoperability-checks.md': internalRedirect('/configure/evidence-oid4vci/'),
    // Disclosure modes and computed answers are one section of How Evidence works.
    '/explanation/disclosure-modes-and-computed-answers/': internalRedirect('/explanation/how-evidence-works/'),
    '/explanation/disclosure-modes-and-computed-answers.md': internalRedirect('/explanation/how-evidence-works/'),
    // Retired monorepo lab tutorials and the integration-patterns page redirect to
    // the cross-product concepts page.
    '/explanation/integration-patterns/': internalRedirect('/start/concepts/'),
    '/explanation/integration-patterns.md': internalRedirect('/start/concepts/'),
    '/tutorials/configure-project-fhir-r4/': internalRedirect('/start/concepts/'),
    '/tutorials/configure-project-snapshot-materialization/': internalRedirect('/decisions/registry-relay-retirement-2026-10-03/'),
    // Problems -> marketing /why
    '/problems/': `${marketing}/why/`,
    '/problems/existing-data-not-service-ready/': `${marketing}/why/`,
    '/problems/apis-over-share-records/': `${marketing}/why/`,
    '/problems/safeguards-need-technical-enforcement/': `${marketing}/why/`,
    '/problems/one-off-integrations/': `${marketing}/why/`,
    '/problems/registry-capabilities-hard-to-discover/': `${marketing}/why/`,
    '/problems/semantics-do-not-line-up/': `${marketing}/why/`,
    '/problems/entity-identity-and-matching/': `${marketing}/why/`,
    // Use cases -> marketing /use-cases
    '/use-cases/': `${marketing}/use-cases/`,
    '/use-cases/business-registry-status/': `${marketing}/use-cases/`,
    '/use-cases/eligibility-or-entitlement-evidence/': `${marketing}/use-cases/`,
    '/use-cases/legacy-registry-api/': `${marketing}/use-cases/`,
    '/use-cases/publish-registry-metadata/': `${marketing}/use-cases/`,
    '/use-cases/inspect-before-integrating/': `${marketing}/use-cases/`,
    // Ecosystem positioning -> marketing /ecosystem
    '/ecosystem/': `${marketing}/ecosystem/`,
    // Why now -> marketing /why-now
    '/start/safer-registry-surfaces/': `${marketing}/why-now/`,
    // Capabilities taxonomy -> the Explanation pages that absorbed it (internal)
    '/capabilities/': internalRedirect('/explanation/architecture/'),
    '/capabilities/describe-registries/': internalRedirect('/explanation/architecture/'),
    '/capabilities/expose-protected-apis/': internalRedirect('/explanation/architecture/'),
    '/capabilities/certify-evidence/': internalRedirect('/explanation/architecture/'),
    '/capabilities/audit-and-operate/': internalRedirect('/explanation/architecture/'),
    '/capabilities/inspect-published-artifacts/': internalRedirect('/explanation/architecture/'),
    // Retired project routes redirect only when a current replacement exists.
    // Solmara Lab is an external adopter, not a Registry Stack product.
    '/projects/registry-lab/demo-flow/': internalRedirect('/'),
  },
  integrations: [
    // Mermaid must come BEFORE starlight: its rehype plugin rewrites
    // ```mermaid fences to <pre class="mermaid"> before Expressive Code
    // would otherwise highlight them as raw code. Diagrams render
    // client-side; autoTheme follows Starlight's data-theme (light/dark).
    mermaid({
      theme: 'default',
      autoTheme: true,
      // Quiet the per-diagram client console logging; errors still log.
      enableLog: false,
    }),
    starlight({
      title: 'Registry stack docs',
      description: 'Documentation for Registry Stack: answer bounded questions with Registry Evidence, build a writable registry with Base Registry Engine, and publish portable registry metadata.',
      // Historical archives keep their sealed search posture. A new released
      // archive is built once on the release runner and carries its exact
      // Pagefind output into production.
      pagefind: !isSearchExcludedBuild,
      plugins: [
        // Generates /llms.txt, /llms-full.txt, and /llms-small.txt for
        // machine consumption. The `details` field carries the discovery
        // pointer so LLM clients know where to find both corpus files.
        // API reference pages (reference/apis/*) are Redoc HTML embeds with
        // minimal prose; they are excluded from llms-small.txt to keep the
        // compact version useful, but remain in llms-full.txt.
        // src/routes/llms.txt.ts writes /llms.txt, which also lists all pages.
        // Every build has these files, also the /v/<version>/ tree of a
        // release, because the header of each Markdown page links them below
        // its own base. Published archives retain their sealed output.
        withPageIndexRoute(starlightLlmsTxt({
          description: 'Documentation for Registry Stack tutorials, product docs, explanations, and API references.',
          details: discoveryHeaderForBase(base),
          exclude: ['reference/apis/**'],
          promote: ['index*', 'explanation/**'],
          demote: ['reference/**', 'decisions/**'],
        }), new URL('./src/routes/llms.txt.ts', import.meta.url)),
        // Renders the pinned OpenAPI documents as native Starlight pages, so the
        // API reference follows the light/dark theme and is indexed by Pagefind
        // search (the old Redoc HTML embeds were light-only and unsearchable).
        // Schemas are produced by scripts/fetch-openapi.mjs in `npm run generate`,
        // which runs before any build. The generated routes live alongside the
        // hand-authored narrative pages (reference/apis/registry-*), which link
        // into them; old /api/*.html links are preserved by redirects above.
        starlightOpenAPI([
          evidenceOpenApiSchema,
          ...[evidenceOid4vciOpenApiSchema].filter(() => hasEvidenceOid4vciOpenApi),
          ...[evidenceOid4vpOpenApiSchema].filter(() => hasEvidenceOid4vpOpenApi),
          ...[caseworkOpenApiSchema].filter(() => hasCasework),
          ...[bookingOpenApiSchema].filter(() => hasBooking),
          ...[notificationsOpenApiSchema].filter(() => hasNotifications),
          ...[coordinatorOpenApiSchema].filter(() => hasCoordinator),
          ...[documentsOpenApiSchema].filter(() => hasDocuments),
          ...[documentGenerationOpenApiSchema].filter(() => hasDocumentGenerationOpenApi),
          ...[discoveryOpenApiSchema].filter(() => hasDiscovery),
          ...[bregOpenApiSchema].filter(() => hasBregOpenApi),
        ]),
      ],
      defaultLocale: 'root',
      locales: {
        root: {
          label: 'English',
          lang: 'en',
        },
      },
      customCss: ['./src/styles/custom.css'],
      routeMiddleware: './src/sidebar-middleware.mjs',
      // Expressive Code settings live in ec.config.mjs, not here: the
      // starlight-openapi plugin replaces this key wholesale. See that file.
      components: {
        Banner: './src/components/RegistryBanner.astro',
        Head: './src/components/RegistryHead.astro',
        Header: './src/components/RegistryHeader.astro',
        PageSidebar: './src/components/RegistryPageSidebar.astro',
        PageTitle: './src/components/RegistryPageTitle.astro',
        Footer: './src/components/RegistryFooter.astro',
        MobileMenuFooter: './src/components/RegistryMobileMenuFooter.astro',
      },
      editLink: {
        baseUrl: 'https://github.com/registrystack/registry-stack/edit/main/docs/site/',
      },
      social: [
        {
          icon: 'github',
          label: 'GitHub',
          href: 'https://github.com/registrystack/registry-stack/tree/main/docs/site',
        },
      ],
      // Product names are the scan targets; the chooser explains their jobs.
      // Start stays open. Starlight opens the active page's ancestors even
      // when their default is collapsed, keeping other journeys out of the way.
      sidebar: [
        {
          label: 'Start',
          items: [
            { label: 'Overview', link: '/' },
            { label: 'Four ways to adopt', slug: 'start/adopt' },
            { label: 'How the products fit together', slug: 'start/concepts' },
          ],
        },
        {
          label: 'Registry Evidence',
          collapsed: true,
          items: [
            { label: 'Overview', slug: 'start/evidence-quickstart' },
            { label: 'Try an age check', slug: 'tutorials/first-evidence-assertion' },
            // The tutorials continue on the first assertion's running project.
            {
              label: 'Choose what to share',
              collapsed: true,
              items: [
                { label: 'How Evidence works', slug: 'explanation/how-evidence-works' },
                { label: 'Control who can request evidence', slug: 'tutorials/control-who-can-request-evidence' },
              ],
            },
            // Consumers need no deployment, but they do need the project the
            // tutorials build on, so their path follows the tutorials and stays
            // separate from wallet delivery.
            {
              label: 'Call from an application',
              collapsed: true,
              items: [
                { label: 'Check age from your app', slug: 'tutorials/request-evidence-from-an-application' },
                { label: 'Request an access token', slug: 'configure/request-an-access-token' },
                { label: 'Verify an answer and manage trust', slug: 'configure/verify-an-evidence-answer' },
              ],
            },
            {
              label: 'Connect a source',
              collapsed: true,
              items: [
                { label: 'Connect an existing API', slug: 'tutorials/connect-an-institution-source' },
                { label: 'Connect a SQLite extract', slug: 'tutorials/connect-a-sqlite-extract' },
                { label: 'Use a BReg lookup', slug: 'configure/breg-evidence' },
              ],
            },
            {
              label: 'Test and deploy',
              collapsed: true,
              items: [
                { label: 'Test, build and deploy', slug: 'tutorials/build-and-deploy-evidence-project' },
                { label: 'Sign with Vault Transit', slug: 'tutorials/move-evidence-to-production-signing' },
                { label: 'Run with Docker Compose', slug: 'tutorials/integrate-evidence-candidate-with-docker-compose' },
                { label: 'Rotate signing keys', slug: 'tutorials/rotate-evidence-signing-keys' },
                { label: 'Audit log', slug: 'operate/evidence-audit' },
                { label: 'Credential status', slug: 'operate/evidence-credential-status' },
              ],
            },
            {
              label: 'Wallet delivery',
              collapsed: true,
              items: [
                { label: 'Enable SD-JWT VC', slug: 'configure/enable-sd-jwt-vc' },
                { label: 'Deliver to a wallet', slug: 'configure/evidence-oid4vci' },
                { label: 'Verify a wallet presentation', slug: 'configure/evidence-oid4vp' },
              ],
            },
            {
              label: 'Reference',
              collapsed: true,
              items: [
                { label: 'Configuration reference', slug: 'reference/evidence-configuration' },
                { label: 'Errors and problem codes', slug: 'reference/evidence-problems' },
                { label: 'Derivation script API', slug: 'reference/evidence-request-adapter-api' },
                { label: 'Fixture contract', slug: 'reference/evidence-fixtures' },
                { label: 'API overview', slug: 'reference/apis/registry-evidence' },
                { label: 'Security model', slug: 'security/evidence' },
              ],
            },
            // The API plugin supplies its own operation groups. An extra HTTP
            // API wrapper would add a disclosure without helping navigation.
            evidenceOpenApiSidebarGroup,
            ...(hasEvidenceOid4vciOpenApi ? [evidenceOid4vciOpenApiSidebarGroup] : []),
            ...(hasEvidenceOid4vpOpenApi ? [evidenceOid4vpOpenApiSidebarGroup] : []),
          ],
        },
        {
          label: 'Base Registry Engine',
          collapsed: true,
          items: [
            { label: 'Overview', slug: 'start/breg-quickstart' },
            { label: 'Try a local register', slug: 'tutorials/first-breg' },
            {
              label: 'Work with records',
              collapsed: true,
              items: [
                { label: 'How a registry works', slug: 'explanation/configuration-defined-registry' },
                { label: "Change a contact's email", slug: 'tutorials/change-a-registry-with-an-action' },
                { label: 'Query from your app', slug: 'tutorials/query-breg-client' },
                { label: 'Query history and corrections', slug: 'configure/breg-history' },
                { label: 'Query geometries', slug: 'configure/breg-spatial-queries' },
              ],
            },
            {
              label: 'Design a register',
              collapsed: true,
              items: [
                { label: 'Start a facility register', slug: 'configure/breg' },
                { label: 'Start from PublicSchema', slug: 'tutorials/derive-a-registry-from-publicschema' },
                { label: 'Actions and Proposals', slug: 'configure/breg-actions' },
                { label: 'Configure Proposals', slug: 'configure/breg-proposals' },
                { label: 'Event records', slug: 'configure/breg-event-records' },
                { label: 'Record timers', slug: 'configure/breg-record-timers' },
                { label: 'Replace BReg WASM handlers', slug: 'configure/breg-wasm-action-handlers' },
                { label: 'Check and test a register', slug: 'configure/breg-journeys' },
              ],
            },
            {
              label: 'Control access',
              collapsed: true,
              items: [
                { label: 'Control access and reads', slug: 'configure/breg-access' },
                { label: 'Gate reads on consent', slug: 'configure/breg-consent' },
                { label: 'Let a person claim a record', slug: 'configure/breg-claim-record' },
                { label: 'Let a person name a delegate', slug: 'configure/breg-delegate-invitation' },
                { label: 'Encrypt a field', slug: 'configure/breg-field-encryption' },
                { label: 'Publish statistics', slug: 'configure/breg-statistics' },
              ],
            },
            {
              label: 'Connect other services',
              collapsed: true,
              items: [
                { label: 'Send events to a webhook', slug: 'operate/breg-webhooks' },
                { label: 'Export a lookup for Evidence', slug: 'configure/breg-evidence' },
                { label: 'Show data from another registry', slug: 'configure/breg-external-views' },
                { label: 'Review changes in Casework', slug: 'tutorials/review-breg-changes-in-casework' },
                // Show the chat assistant only in docsets that publish the citizen services.
                ...(hasBregServices ? [{ label: 'Citizen chat assistant', slug: 'configure/citizen-chat-assistant' }] : []),
              ],
            },
            {
              label: 'Deploy and operate',
              collapsed: true,
              items: [
                { label: 'Deploy and serve', slug: 'operate/breg' },
                { label: 'Change an active registry', slug: 'operate/breg-changes' },
                { label: 'Monitor and recover', slug: 'operate/breg-monitor' },
                { label: 'Subject access log', slug: 'operate/breg-access-log' },
                { label: 'Retain, erase, and audit', slug: 'operate/breg-retention' },
                { label: 'Import and export records', slug: 'operate/breg-data' },
                { label: 'Refresh and recover external projections', slug: 'configure/breg-external-projections' },
              ],
            },
            {
              label: 'Call from an application',
              collapsed: true,
              items: [
                { label: 'Client reference', slug: 'reference/breg-client-capabilities' },
                { label: 'Client API reference', slug: 'reference/client-api' },
                { label: 'TypeScript clients', slug: 'reference/typescript-clients' },
                { label: 'API reference', slug: 'reference/breg-api' },
                { label: 'Mandate checks', slug: 'reference/mandate-checks' },
                { label: 'Task grants and standing agents', slug: 'reference/breg-task-grants' },
                { label: 'Authenticate with eSignet', slug: 'explanation/esignet-authentication-over-breg' },
              ],
            },
            {
              label: 'Reference',
              collapsed: true,
              items: [
                { label: 'Configuration reference', slug: 'reference/breg-configuration' },
                { label: 'Security model', slug: 'security/breg' },
              ],
            },
            ...(hasBregOpenApi ? [bregOpenApiSidebarGroup] : []),
          ],
        },
        ...(hasCasework ? [{
          label: 'Registry Casework',
          collapsed: true,
          items: [
            { label: 'Overview', slug: 'start/casework' },
            { label: 'Decide your first ReviewRequest', slug: 'tutorials/first-casework' },
            {
              label: 'Author a policy',
              collapsed: true,
              items: [
                { label: 'Author a policy', slug: 'configure/casework' },
                { label: 'Receive completion wakes', slug: 'configure/casework-completion-receivers' },
                { label: 'Tell officers about tasks', slug: 'configure/casework-task-hooks' },
              ],
            },
            {
              label: 'Deploy and operate',
              collapsed: true,
              items: [
                { label: 'Deploy Casework', slug: 'operate/casework' },
                { label: 'Change an active package', slug: 'operate/change-a-casework-package' },
                { label: 'Retention and audit', slug: 'operate/casework-retention' },
              ],
            },
            {
              label: 'Compose',
              collapsed: true,
              items: [
                { label: 'Review a Proposal in Casework', slug: 'tutorials/review-breg-changes-in-casework' },
              ],
            },
            { label: 'Configuration reference', slug: 'reference/casework-configuration' },
            { label: 'Task grants', slug: 'reference/casework-task-grants' },
            { label: 'API contract', slug: 'reference/apis/registry-casework' },
            caseworkOpenApiSidebarGroup,
            { label: 'Client API reference', slug: 'reference/client-api' },
            { label: 'Security model', slug: 'security/casework' },
          ],
        }] : []),
        ...(hasBooking ? [{
          label: 'Registry Booking',
          collapsed: true,
          items: [
            { label: 'Overview', slug: 'start/booking' },
            { label: 'Prove your first booking policy', slug: 'tutorials/first-booking' },
            { label: 'Author a policy', slug: 'configure/booking' },
            { label: 'Deploy and operate Booking', slug: 'operate/booking' },
            { label: 'Configuration reference', slug: 'reference/booking-configuration' },
            { label: 'Task grants', slug: 'reference/booking-task-grants' },
            { label: 'API contract', slug: 'reference/apis/registry-booking' },
            bookingOpenApiSidebarGroup,
            { label: 'Security model', slug: 'security/booking' },
          ],
        }] : []),
        ...(hasDocumentGeneration ? [{
          label: 'Registry Document Generation',
          collapsed: true,
          items: [
            { label: 'Overview', slug: 'start/registry-document-generation' },
            { label: 'Render your first document', slug: 'tutorials/first-document-generation' },
            { label: 'Deploy Document Generation', slug: 'operate/registry-document-generation' },
            { label: 'Configuration reference', slug: 'reference/document-generation-configuration' },
            { label: 'What a template receives', slug: 'reference/document-generation-payload' },
            ...(hasDocumentGenerationOpenApi ? [documentGenerationOpenApiSidebarGroup] : []),
            { label: 'Security model', slug: 'security/document-generation' },
          ],
        }] : []),
        ...(hasNotifications ? [{
          label: 'Registry Notifications',
          collapsed: true,
          items: [
            { label: 'Overview', slug: 'start/notifications' },
            { label: 'Send your first message', slug: 'tutorials/first-notifications' },
            { label: 'Author a package', slug: 'configure/notifications' },
            { label: 'Deploy Notifications', slug: 'operate/notifications' },
            { label: 'Configuration reference', slug: 'reference/notifications-configuration' },
            { label: 'API contract', slug: 'reference/apis/registry-notifications' },
            notificationsOpenApiSidebarGroup,
            { label: 'Client API reference', slug: 'reference/client-api' },
            { label: 'Security model', slug: 'security/notifications' },
          ],
        }] : []),
        ...(hasCoordinator ? [{
          label: 'Registry Coordinator',
          collapsed: true,
          items: [
            { label: 'Overview', slug: 'start/coordinator' },
            { label: 'Review an application and send a notice', slug: 'tutorials/review-an-application-and-send-a-notice' },
            { label: 'Author a flow', slug: 'configure/coordinator' },
            { label: 'Deploy Coordinator', slug: 'operate/coordinator' },
            { label: 'Configuration reference', slug: 'reference/coordinator-configuration' },
            { label: 'API contract', slug: 'reference/apis/registry-coordinator' },
            coordinatorOpenApiSidebarGroup,
            { label: 'Security model', slug: 'security/coordinator' },
          ],
        }] : []),
        ...(selectedDocset.products?.['registry-flow'] ? [{
          label: 'Registry Flow',
          collapsed: true,
          items: [
            { label: 'Simulate a permit decision', slug: 'start/flow' },
            { label: 'Configure a procedure', slug: 'configure/flow' },
            { label: 'Run a renewal with connected products', slug: 'operate/flow' },
            { label: 'Activities and configuration', slug: 'reference/flow-configuration' },
            { label: 'Security and limits', slug: 'security/flow' },
          ],
        }] : []),
        ...(hasDocuments ? [{
          label: 'Registry Document Store',
          collapsed: true,
          items: [
            { label: 'Overview', slug: 'start/documents' },
            { label: 'Check your first project', slug: 'tutorials/first-documents' },
            { label: 'Deploy and operate the Document Store', slug: 'operate/documents' },
            { label: 'Configuration reference', slug: 'reference/documents-configuration' },
            { label: 'API reference', slug: 'reference/apis/registry-documents' },
            documentsOpenApiSidebarGroup,
            { label: 'Security model', slug: 'security/documents' },
          ],
        }] : []),
        ...(hasAdapter ? [{
          label: 'Registry Adapter',
          collapsed: true,
          items: [
            { label: 'Configure an Adapter project', slug: 'configure/adapter' },
            { label: 'Adapter route language', slug: 'configure/adapter-routes' },
            { label: 'GovStack Consultation and Write', slug: 'configure/adapter-consultation' },
            { label: 'Adapter ingestion jobs', slug: 'configure/adapter-jobs' },
            { label: 'Ingestion job sources', slug: 'configure/adapter-ingestion-jobs' },
            { label: 'Job packs', slug: 'configure/adapter-packs' },
            { label: 'Operate the Adapter', slug: 'operate/adapter' },
            { label: 'Effective operation contract', slug: 'reference/adapter-effective-contract' },
            { label: 'Security model', slug: 'security/adapter' },
          ],
        }] : []),
        {
          label: 'Registry Discovery',
          collapsed: true,
          items: [
            { label: 'Overview', slug: 'start/discovery' },
            { label: 'Publish and consume an index', slug: 'tutorials/publish-and-consume-discovery-index' },
            { label: 'Package and run an index', slug: 'configure/discovery' },
            ...(hasDiscovery ? [discoveryOpenApiSidebarGroup] : []),
          ],
        },
        {
          label: 'Operations',
          collapsed: true,
          items: [
            { label: 'Handoff and recovery', slug: 'operate' },
            { label: 'Call an API with rstack', slug: 'configure/api-connections' },
            { label: 'Run a project with rstack dev', slug: 'configure/run-a-project-with-rstack-dev' },
            { label: 'Deployment posture', slug: 'operate/deployment-posture' },
            { label: 'Run several products in one process', slug: 'operate/one-process' },
            { label: 'Rotate credentials and trust', slug: 'operate/advanced/rotate-credentials-and-trust' },
            { label: 'Bring your own issuer', slug: 'operate/advanced/connect-an-oidc-issuer' },
            { label: 'Generate ThunderID configuration', slug: 'operate/advanced/generate-identity-configuration' },
            { label: 'Configure the session service', slug: 'configure/session' },
            { label: 'Session service security model', slug: 'security/session' },
            { label: 'Inspect and diagnose', slug: 'operate/advanced/inspect-and-diagnose' },
            { label: 'Back up and restore', slug: 'operate/advanced/back-up-and-restore' },
            { label: 'Check a release', slug: 'operate/advanced/check-a-release' },
            { label: 'Upgrade and retire', slug: 'operate/advanced/upgrade-and-retire' },
            { label: 'Retention and persistent state', slug: 'operate/retention-and-persistent-state' },
            { label: 'Find and clear stuck work', slug: 'operate/stuck-work' },
            { label: 'Production hardening', slug: 'security/hardening-checklist' },
            {
              label: 'Security',
              collapsed: true,
              items: [
                { label: 'Overview', slug: 'security' },
                { label: 'Threat model', slug: 'explanation/threat-model' },
                { label: 'Known limitations', slug: 'explanation/known-limitations' },
                { label: 'Post-quantum cryptography', slug: 'security/post-quantum-cryptography' },
                { label: 'Report a vulnerability', slug: 'security/report-a-vulnerability' },
                { label: 'Support window', slug: 'security/support-window' },
                { label: 'Release trust', slug: 'security/openssf-evidence' },
              ],
            },
          ],
        },
        {
          label: 'Design',
          collapsed: true,
          items: [
            { label: 'Architecture', slug: 'explanation/architecture' },
            { label: 'Where each rule lives', slug: 'explanation/where-each-rule-lives' },
            { label: 'Data minimization', slug: 'explanation/data-minimization-and-purpose-limitation' },
            { label: 'DPI safeguards', slug: 'explanation/dpi-safeguards-alignment' },
            { label: 'Retired products', slug: 'decisions/registry-relay-retirement-2026-10-03' },
          ],
        },
        {
          label: 'Reference',
          collapsed: true,
          items: [
            { label: 'Product APIs and reference', slug: 'reference' },
            { label: 'Errors and status codes', slug: 'reference/errors' },
            { label: 'Posture diagnostic codes', slug: 'reference/posture-diagnostics' },
            { label: 'Tokens, claims and headers', slug: 'reference/tokens-claims-and-headers' },
            { label: 'Receive signed deliveries', slug: 'reference/delivery-signing' },
            { label: 'TypeScript clients', slug: 'reference/typescript-clients' },
            { label: 'Environment variables', slug: 'reference/environment-variables' },
            { label: 'Configuration files', slug: 'reference/configuration-files' },
            ...cliReferenceSidebar(undefined, { omit: omittedCliBinaries(selectedDocset) }),
            {
              label: 'Compatibility',
              collapsed: true,
              items: [
                { label: 'Contracts', slug: 'reference/contracts' },
                { label: 'API stability and versioning', slug: 'reference/api-stability' },
                { label: 'Standards', slug: 'reference/standards' },
              ],
            },
            // Flatten the generated Diataxis categories here: product and
            // page are enough context inside Reference.
            {
              label: 'Registry Manifest',
              collapsed: true,
              items: flattenSidebarGroups(generatedProduct('Manifest').items),
            },
            // Older docsets can predate the generated Evidence product pages.
            ...(optionalGeneratedProduct('Evidence')
              ? [
                  {
                    label: 'Registry Evidence',
                    collapsed: true,
                    items: flattenSidebarGroups(generatedProduct('Evidence').items),
                  },
                ]
              : []),
            { label: 'Changelog', slug: 'changelog' },
            { label: 'Privacy', slug: 'privacy' },
            { label: 'Accessibility', slug: 'accessibility' },
            // The glossary is a lookup, not a first encounter, so it ends Reference.
            { label: 'Glossary', slug: 'reference/glossary' },
          ],
        },
      ],
    }),
    ...(isSearchExcludedBuild ? [disabledSitemap] : [sitemap()]),
  ],
});

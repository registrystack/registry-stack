// The configuration formats an adopter writes come from the platform format
// registry, which products/platform/scripts/check-config-conventions.py holds
// to the code. Generated formats are left out: no adopter writes them.
import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';

import { publishJson } from './configuration-reference.mjs';

const scriptDir = dirname(fileURLToPath(import.meta.url));
const defaultDocsRoot = resolve(scriptDir, '..');
const defaultRepoRoot = resolve(defaultDocsRoot, '../..');

export const SOURCE = 'products/platform/config-formats.yaml';
export const FORMAT_VERSION = 1;
export const AUDIENCES = ['authored', 'operator'];
export const STABILITIES = ['promised', 'experimental', 'unpromised'];

// Products in sidebar order. `docsetProduct` names the docsets.yaml product key
// a docset must carry to publish the product's formats, or null when every
// docset publishes them. `references` are the docs pages that explain the
// product's files, as content entry ids.
export const PRODUCTS = [
  {
    id: 'evidence',
    title: 'Registry Evidence',
    docsetProduct: 'registry-evidence',
    checkPage: 'reference/evidence-configuration',
    references: [
      { label: 'Registry Evidence configuration reference', page: 'reference/evidence-configuration' },
    ],
  },
  {
    id: 'breg',
    title: 'Base Registry Engine',
    docsetProduct: null,
    checkPage: 'reference/breg-configuration',
    references: [
      { label: 'Base Registry Engine configuration reference', page: 'reference/breg-configuration' },
    ],
  },
  {
    id: 'confirmation',
    title: 'Registry Confirmation',
    docsetProduct: 'registry-breg-services',
    checkPage: 'configure/citizen-chat-assistant',
    references: [
      { label: 'Citizen chat assistant', page: 'configure/citizen-chat-assistant' },
    ],
  },
  {
    id: 'rstack',
    title: 'Registry Stack development runner',
    docsetProduct: 'registry-stack',
    checkPage: 'configure/run-a-project-with-rstack-dev',
    references: [
      { label: 'Run a project with rstack dev', page: 'configure/run-a-project-with-rstack-dev' },
    ],
  },
  {
    id: 'casework',
    title: 'Registry Casework',
    docsetProduct: 'registry-casework',
    checkPage: 'configure/casework',
    references: [
      { label: 'Author a Casework policy', page: 'configure/casework' },
      { label: 'Deploy Registry Casework', page: 'operate/casework' },
    ],
  },
  {
    id: 'booking',
    title: 'Registry Booking',
    docsetProduct: 'registry-booking',
    checkPage: 'reference/booking-configuration',
    references: [
      { label: 'Registry Booking configuration reference', page: 'reference/booking-configuration' },
      { label: 'Registry Booking API', page: 'reference/apis/registry-booking' },
    ],
  },
  {
    id: 'document-generation',
    title: 'Registry Document Generation',
    docsetProduct: 'registry-document-generation',
    checkPage: 'reference/document-generation-configuration',
    references: [
      { label: 'Render your first document', page: 'tutorials/first-document-generation' },
      { label: 'Deploy Registry Document Generation', page: 'operate/registry-document-generation' },
      { label: 'Registry Document Generation configuration reference', page: 'reference/document-generation-configuration' },
    ],
  },
  {
    id: 'notifications',
    title: 'Registry Notifications',
    docsetProduct: 'registry-notifications',
    checkPage: 'reference/notifications-configuration',
    references: [
      { label: 'Author a Notifications package', page: 'configure/notifications' },
      { label: 'Deploy Registry Notifications', page: 'operate/notifications' },
      { label: 'Registry Notifications configuration reference', page: 'reference/notifications-configuration' },
    ],
  },
  {
    id: 'discovery',
    title: 'Registry Discovery',
    docsetProduct: null,
    checkPage: 'configure/discovery',
    references: [
      { label: 'Package and run a Registry Discovery index', page: 'configure/discovery' },
    ],
  },
  {
    id: 'manifest',
    title: 'Registry Manifest',
    docsetProduct: 'registry-manifest',
    checkPage: 'products/registry-manifest/validate-and-render',
    references: [
      { label: 'Registry Manifest reference', page: 'products/registry-manifest/reference' },
    ],
  },
  {
    id: 'documents',
    title: 'Document Store',
    docsetProduct: 'registry-documents',
    checkPage: 'reference/documents-configuration',
    references: [
      { label: 'Deploy and operate the Document Store', page: 'operate/documents' },
      { label: 'Document Store configuration reference', page: 'reference/documents-configuration' },
    ],
  },
  {
    id: 'adapter',
    title: 'Registry Adapter',
    docsetProduct: 'registry-adapter',
    checkPage: 'configure/adapter',
    references: [
      { label: 'Configure an Adapter project', page: 'configure/adapter' },
      { label: 'Operate the Adapter', page: 'operate/adapter' },
    ],
  },
  {
    id: 'flow',
    title: 'Registry Flow',
    docsetProduct: 'registry-flow',
    checkPage: 'reference/flow-configuration',
    references: [
      { label: 'Check a permit procedure', page: 'start/flow' },
      { label: 'Configure a procedure', page: 'configure/flow' },
      { label: 'Run a renewal with connected products', page: 'operate/flow' },
    ],
  },
  {
    id: 'platform',
    title: 'Registry Platform',
    docsetProduct: null,
    // Platform checks span several binaries, some without published CLI pages.
    checkPage: null,
    references: [],
  },
];

// Formats a docset publishes apart from the rest of their product.
export const FORMAT_DOCSET_PRODUCTS = {
  'platform/mcp-runtime': 'registry-breg-services',
};

// The registry writes `none` where a format has no value yet.
function named(value) {
  if (value === undefined || value === null || value === 'none') return null;
  if (typeof value !== 'string' || value === '') {
    throw new Error(`expected a string or none, found ${JSON.stringify(value)}`);
  }
  return value;
}

// A check command names its arguments as {project}; the site writes a value the
// reader replaces as <project>.
function placeholders(command) {
  return command.replace(/\{([a-z]+)\}/g, '<$1>');
}

function formatRow(entry) {
  const where = `${SOURCE} format ${entry.id}`;
  if (!STABILITIES.includes(entry.stability)) {
    throw new Error(`${where} has stability ${entry.stability}; expected one of ${STABILITIES.join(', ')}`);
  }
  if (!Array.isArray(entry.files) || entry.files.length === 0) {
    throw new Error(`${where} names no files`);
  }
  const current = entry.current === 'none' ? {} : entry.current;
  if (current === null || typeof current !== 'object') {
    throw new Error(`${where} has no current header record`);
  }
  const schema = entry.schema === 'none' || entry.schema === undefined ? {} : entry.schema;
  const check = named(entry.check);
  if (check !== null && /[{}]/.test(placeholders(check))) {
    throw new Error(`${where} has a check command with an unreadable placeholder: ${check}`);
  }
  return {
    id: entry.id,
    title: entry.title,
    audience: entry.audience,
    files: entry.files,
    syntax: entry.syntax,
    apiVersion: named(current.apiVersion),
    kind: named(current.kind),
    exceptionClass: entry.exceptionClass ?? null,
    schemaId: named(schema.id),
    schemaPath: named(schema.path),
    check: check === null ? null : placeholders(check),
    stability: entry.stability,
    docsetProduct: FORMAT_DOCSET_PRODUCTS[entry.id] ?? null,
  };
}

// Keep existing links to the primary version. Other supported envelopes get
// their own header, schema and check anchor under the same product.
function versionRows(entry) {
  const primary = formatRow(entry);
  const seen = new Set([primary.apiVersion]);
  const rows = [primary];
  for (const { current, schema } of entry.additionalVersions ?? []) {
    const additional = formatRow({ ...entry, current, schema });
    const { apiVersion, kind, schemaId, schemaPath } = additional;
    const prefix = `id.registrystack.org/formats/${entry.id}/`;
    if (!apiVersion?.startsWith(prefix) || kind !== primary.kind || !schemaId || !schemaPath) {
      throw new Error(`${SOURCE} format ${entry.id} has an invalid additional header or schema`);
    }
    if (seen.has(apiVersion)) {
      throw new Error(`${SOURCE} format ${entry.id} has duplicate apiVersion ${apiVersion}`);
    }
    seen.add(apiVersion);
    const version = apiVersion.slice(prefix.length);
    rows.push({ ...additional, id: `${entry.id}@${version}`, title: `${entry.title} (${version})` });
  }
  return rows;
}

export async function buildConfigurationFormats(repoRoot = defaultRepoRoot) {
  const registry = parse(await readFile(resolve(repoRoot, SOURCE), 'utf8'));
  if (!Array.isArray(registry?.formats) || registry.formats.length === 0) {
    throw new Error(`${SOURCE} lists no formats`);
  }
  const known = new Set(PRODUCTS.map((product) => product.id));
  for (const entry of registry.formats) {
    if (!known.has(entry.product)) {
      throw new Error(`${SOURCE} format ${entry.id} belongs to ${entry.product}, which the docs site does not name; add it to PRODUCTS`);
    }
    if (![...AUDIENCES, 'generated'].includes(entry.audience)) {
      throw new Error(`${SOURCE} format ${entry.id} has audience ${entry.audience}`);
    }
  }
  for (const id of Object.keys(FORMAT_DOCSET_PRODUCTS)) {
    if (!registry.formats.some((entry) => entry.id === id)) {
      throw new Error(`FORMAT_DOCSET_PRODUCTS names ${id}, which ${SOURCE} does not list`);
    }
  }
  const products = PRODUCTS.map((product) => ({
    ...product,
    formats: registry.formats
      .filter((entry) => entry.product === product.id && AUDIENCES.includes(entry.audience))
      .flatMap(versionRows),
  })).filter((product) => product.formats.length > 0);
  return {
    format_version: FORMAT_VERSION,
    generator: 'docs/site/scripts/generate-configuration-formats.mjs',
    source: SOURCE,
    products,
  };
}

export async function generateConfigurationFormats(
  docsRoot = defaultDocsRoot,
  repoRoot = defaultRepoRoot,
) {
  const document = await buildConfigurationFormats(repoRoot);
  await publishJson(resolve(docsRoot, 'src/data/generated/configuration-formats.json'), document);
  const total = document.products.reduce((sum, product) => sum + product.formats.length, 0);
  console.log(`Generated the configuration format table for ${total} formats across ${document.products.length} products.`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await generateConfigurationFormats();
}

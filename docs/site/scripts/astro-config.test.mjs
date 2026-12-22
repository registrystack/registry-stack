import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildNotaryRetirementRedirects } from '../src/lib/notary-retirement-redirects.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const configSource = readFileSync(resolve(here, '../astro.config.mjs'), 'utf8');
const helperSource = configSource.match(
  /export function resolveDocsetBuildContext[\s\S]*?^}\n/m,
)?.[0];

assert.ok(helperSource, 'could not load resolveDocsetBuildContext from astro.config.mjs');
const helperUrl = `data:text/javascript,${encodeURIComponent(helperSource)}`;
const { resolveDocsetBuildContext } = await import(helperUrl);

const docsets = {
  current: 'latest',
  released: 'v0.8.4',
  docsets: [
    { id: 'latest', status: 'current', availability: 'unreleased', path: '/dev/', products: { 'registry-casework': { ref: 'HEAD' } } },
    { id: 'v0.8.4', status: 'archived', availability: 'released', path: '/v/0.8.4/', products: {} },
    { id: 'v0.29.0', status: 'archived', availability: 'candidate', path: '/v/0.29.0/', products: {} },
    { id: 'v0.30.0', status: 'archived', availability: 'candidate', path: '/v/0.30.0/', products: { 'registry-casework': { ref: 'v0.30.0' } } },
  ],
};
const currentOnlyPath = '/products/registry-notary/opencrvs-onboarding/';

test('current docset without a base keeps current-only redirects internal', () => {
  const context = resolveDocsetBuildContext(docsets, { DOCS_DOCSET: 'latest' });

  assert.equal(context.base, undefined);
  assert.equal(context.isArchivedBuild, false);
  assert.equal(context.hasCasework, true);
  assert.equal(context.isHistoricalArchiveBuild, false);
  assert.equal(context.isSearchExcludedBuild, true);
  assert.equal(context.currentDocsetRedirect(currentOnlyPath), currentOnlyPath);
});

test('current docset with a development base remains current', () => {
  const context = resolveDocsetBuildContext(docsets, {
    DOCS_DOCSET: 'latest',
    DOCS_BASE: '/dev',
  });

  assert.equal(context.isArchivedBuild, false);
  assert.equal(
    context.currentDocsetRedirect(currentOnlyPath),
    `/dev${currentOnlyPath}`,
  );
});

test('archived docset redirects current-only pages to protected main', () => {
  const context = resolveDocsetBuildContext(docsets, {
    DOCS_DOCSET: 'v0.8.4',
    DOCS_BASE: '/v/0.8.4/',
  });

  assert.equal(context.isArchivedBuild, true);
  assert.equal(context.hasCasework, false);
  assert.equal(context.isHistoricalArchiveBuild, false);
  assert.equal(
    context.currentDocsetRedirect(currentOnlyPath),
    `https://docs.registrystack.org/dev${currentOnlyPath}`,
  );
});

test('v0.30 archive includes Casework while v0.29-era archives do not', () => {
  const priorArchive = resolveDocsetBuildContext(docsets, {
    DOCS_DOCSET: 'v0.29.0',
    DOCS_BASE: '/v/0.29.0/',
  });
  const archive = resolveDocsetBuildContext(docsets, {
    DOCS_DOCSET: 'v0.30.0',
    DOCS_BASE: '/v/0.30.0/',
  });

  assert.equal(priorArchive.isArchivedBuild, true);
  assert.equal(priorArchive.hasCasework, false);
  assert.equal(archive.isArchivedBuild, true);
  assert.equal(archive.hasCasework, true);
  assert.equal(archive.currentDocsetRedirect('/start/casework/'),
    'https://docs.registrystack.org/dev/start/casework/');
});

test('archived Notary redirects resolve current retirement and Evidence replacements', () => {
  const context = resolveDocsetBuildContext(docsets, {
    DOCS_DOCSET: 'v0.8.4',
    DOCS_BASE: '/v/0.8.4/',
  });
  const redirects = buildNotaryRetirementRedirects(context.currentDocsetRedirect);

  assert.equal(
    redirects['/spec/rs-pr-notary/'],
    'https://docs.registrystack.org/dev/decisions/registry-relay-retirement-2026-10-03/',
  );
  assert.equal(
    redirects['/products/registry-notary/source-claim-modeling-guide/'],
    'https://docs.registrystack.org/dev/tutorials/build-and-deploy-evidence-project/',
  );
});

test('unsupported archive flags cannot make current components and config disagree', () => {
  const context = resolveDocsetBuildContext(docsets, {
    DOCS_DOCSET: 'latest',
    DOCS_BASE: '/snapshot',
    DOCS_ARCHIVE: 'true',
  });

  assert.equal(context.isArchivedBuild, false);
  assert.equal(context.currentDocsetRedirect(currentOnlyPath), `/snapshot${currentOnlyPath}`);
});

test('only search-excluded builds disable Pagefind output', () => {
  assert.match(configSource, /pagefind:\s*!isSearchExcludedBuild/);
});

test('OpenAPI pages share the class attribute for scoped styles in both archive trees', () => {
  assert.match(configSource, /scopedStyleStrategy:\s*['"]class['"]/);
});

test('released archive builds ignore the mutable released pointer', () => {
  const context = resolveDocsetBuildContext(docsets, {
    DOCS_DOCSET: 'v0.8.4',
    DOCS_BASE: '/',
    DOCS_RELEASED_ARCHIVE: 'true',
  });

  assert.equal(context.isReleasedArchiveBuild, true);
  assert.equal(context.isHistoricalArchiveBuild, false);
  assert.equal(context.isSearchExcludedBuild, false);
});

test('historical archives and unreleased development builds disable sitemap output', () => {
  assert.match(
    configSource,
    /isSearchExcludedBuild\s*\?\s*\[disabledSitemap\]\s*:\s*\[sitemap\(\)\]/,
  );
});

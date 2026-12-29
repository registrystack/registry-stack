#!/usr/bin/env node
// Post-build assertion script: verifies that the AI corpus files and sample
// per-page Markdown files exist and have the expected content.
//
// Run after `npx astro build`:
//   node scripts/check-llms.mjs
//
// Exits non-zero with a descriptive message on any failure.

import { readFile, readdir } from 'node:fs/promises';
import { relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import YAML from 'yaml';
import { isGeneratedApiDir } from '../src/lib/generated-api-bases.mjs';
import { describedVersion, isCommandPage } from '../src/lib/llms-index.mjs';
import {
  INDEX_CHARACTERS,
  checkedDocset,
  corpusRequirements,
  isRegularFile,
  namesDraftPage,
  pageIndexProblems,
  partProblems,
  sampleMarkdownFiles,
  unreachableCommandPages,
  versionIndexLength,
} from './check-llms-contract.mjs';

const here = fileURLToPath(new URL('.', import.meta.url));
const distDir = process.env.DOCS_DIST_DIR
  ? resolve(process.env.DOCS_DIST_DIR)
  : resolve(here, '../dist');
const docsDir = resolve(here, '../src/content/docs');
const publicBase = `/${String(process.env.DOCS_PUBLIC_BASE || '/')
  .replace(/^\/+|\/+$/g, '')}/`.replace(/^\/\/$/, '/');
const canonicalRoot = `https://docs.registrystack.org${publicBase}`;

// Load the discovery header from its single source of truth so this post-build
// check fails loudly if the built corpus or any per-page .md drifts from it.
// We extract the template-literal value with a regex rather than importing the
// .ts (this script runs under plain node, no transpiler).
const pageMarkdownSource = await readFile(resolve(here, '../src/lib/page-markdown.ts'), 'utf8');
const headerMatch = pageMarkdownSource.match(/DISCOVERY_HEADER = `([\s\S]*?)`/);
if (!headerMatch) {
  console.error('check-llms: could not extract DISCOVERY_HEADER from src/lib/page-markdown.ts');
  process.exit(1);
}
const DISCOVERY_HEADER = headerMatch[1].replaceAll(
  'https://docs.registrystack.org/',
  canonicalRoot,
);
const HEADER_LINES = DISCOVERY_HEADER.split('\n');

// Site roots: the main build root plus every archived docset mount point.
// A page served at one of these roots maps its Markdown to "<root>/index.md"
// (mirroring the URL), whereas every other page maps to "<dir>.md". Driven by
// the docsets manifest so archive mount points are never hard-coded here.
const docsetsManifest = JSON.parse(
  await readFile(resolve(here, '../src/data/generated/docsets.json'), 'utf8'),
);
const docset = checkedDocset(docsetsManifest, process.env);
const rootDirs = new Set(docsetsManifest.docsets.map((d) => d.path.replace(/^\/+|\/+$/g, '')));
rootDirs.add(''); // main build root, in case the manifest omits the '/' docset

let passed = 0;
let failed = 0;

/** @param {string} label @param {boolean} ok @param {string} [detail] */
function assert(label, ok, detail) {
  if (ok) {
    console.log(`  ok  ${label}`);
    passed += 1;
  } else {
    console.error(`  FAIL  ${label}${detail ? `\n        ${detail}` : ''}`);
    failed += 1;
  }
}

/** @param {string} rel */
async function readDist(rel) {
  return readFile(resolve(distDir, rel), 'utf8');
}

/** @param {string} rel */
async function exists(rel) {
  return isRegularFile(resolve(distDir, rel));
}

/**
 * Recursively collect the directory of every index.html under dist/, returned
 * as a slash path relative to dist/ ('' for the site root). Used to drive the
 * exhaustive per-page .md coverage check.
 * @param {string} rel
 * @returns {Promise<string[]>}
 */
async function findPageDirs(rel = '') {
  const out = [];
  const entries = await readdir(resolve(distDir, rel || '.'), { withFileTypes: true });
  for (const entry of entries) {
    const childRel = rel ? `${rel}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      out.push(...(await findPageDirs(childRel)));
    } else if (entry.name === 'index.html') {
      out.push(rel);
    }
  }
  return out;
}

/**
 * Find every Starlight draft source and map its content ID to built outputs.
 * @param {string} rel
 * @returns {Promise<Array<{ source: string, title: string, pagePath: string, htmlRel: string, mdRel: string }>>}
 */
async function findDraftPages(rel = '') {
  const out = [];
  const entries = await readdir(resolve(docsDir, rel || '.'), { withFileTypes: true });
  for (const entry of entries) {
    const childRel = rel ? `${rel}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      out.push(...(await findDraftPages(childRel)));
      continue;
    }
    if (!entry.isFile() || !/\.(?:md|mdx)$/.test(entry.name)) continue;

    const source = await readFile(resolve(docsDir, childRel), 'utf8');
    const frontmatterMatch = source.match(/^---\n([\s\S]*?)\n---\n/);
    if (!frontmatterMatch) throw new Error(`${childRel} has no parseable YAML frontmatter`);
    const data = YAML.parse(frontmatterMatch[1]);
    if (data.draft !== true) continue;

    const id = childRel.replace(/\.(?:md|mdx)$/, '');
    const pagePath = id === 'index' ? '' : id.replace(/\/index$/, '');
    out.push({
      source: childRel,
      title: data.title,
      pagePath,
      htmlRel: pagePath ? `${pagePath}/index.html` : 'index.html',
      mdRel: pagePath ? `${pagePath}.md` : 'index.md',
    });
  }
  return out;
}

console.log('check-llms: verifying AI corpus files in dist/\n');

// ---- 1. Required corpus files exist ----
const corpusFiles = ['llms.txt', 'llms-full.txt', 'llms-small.txt'];
const corpusPresent = await Promise.all(corpusFiles.map((f) => exists(f)));
const corpusContents = new Map();
for (let i = 0; i < corpusFiles.length; i += 1) {
  assert(`dist/${corpusFiles[i]} exists`, corpusPresent[i]);
  if (corpusPresent[i]) corpusContents.set(corpusFiles[i], await readDist(corpusFiles[i]));
}

// ---- 2. llms-full.txt contains the selected docset's product names ----
if (corpusPresent[1]) {
  const full = corpusContents.get('llms-full.txt');
  for (const requirement of corpusRequirements(docset)) {
    assert(
      `llms-full.txt mentions "${requirement.label}"`,
      requirement.pattern.test(full),
      `expected "${requirement.label}" (case-insensitive) in llms-full.txt`,
    );
  }
  // Verify at least one tutorial appears in the full corpus.
  assert(
    'llms-full.txt contains at least one tutorial page',
    /tutorial/i.test(full),
    'expected at least one tutorial reference in llms-full.txt',
  );
}

// ---- 3. llms.txt carries the full discovery header (drift guard) ----
// astro.config.mjs feeds DISCOVERY_HEADER into the plugin's `details`, which
// src/routes/llms.txt.ts prints, so every line must surface in the built
// llms.txt. Asserting line-by-line means a change to the header in
// page-markdown.ts that doesn't reach the corpus fails here instead of shipping
// a silently-divergent pointer.
if (corpusPresent[0]) {
  const index = corpusContents.get('llms.txt');
  for (const line of HEADER_LINES) {
    assert(
      `llms.txt contains discovery header line: "${line}"`,
      index.includes(line),
      'expected this DISCOVERY_HEADER line in llms.txt',
    );
  }
  assert(
    'llms.txt references llms-small.txt',
    index.includes('llms-small.txt'),
    'expected "llms-small.txt" link in llms.txt',
  );
}

// ---- 4. Starlight drafts do not leak into machine-readable outputs ----
// Draft HTML routes may exist only as redirect stubs. Draft source content
// must never produce a Markdown endpoint or corpus page.
const draftPages = await findDraftPages();
for (const page of draftPages) {
  assert(
    `draft ${page.source} does not emit dist/${page.mdRel}`,
    !(await exists(page.mdRel)),
    `remove the draft page from src/pages/[...slug].md.ts getStaticPaths`,
  );

  const htmlPresent = await exists(page.htmlRel);
  const html = htmlPresent ? await readDist(page.htmlRel) : '';
  const isRedirect = /http-equiv=["']?refresh/i.test(html);
  assert(
    `draft ${page.source} has no published HTML content`,
    !htmlPresent || isRedirect,
    `dist/${page.htmlRel} exists and is not a redirect stub`,
  );
  for (const [file, content] of corpusContents) {
    assert(
      `${file} excludes draft entry "${page.title}"`,
      !namesDraftPage(content, page, canonicalRoot),
      `found a corpus page entry for draft source ${page.source}`,
    );
  }
}
console.log(`  ..  ${draftPages.length} draft pages checked for machine-output leaks`);

// ---- 5. Sample per-page .md files begin with the full discovery header ----
const sampleFiles = sampleMarkdownFiles(docset);

for (const f of sampleFiles) {
  const fileExists = await exists(f);
  assert(`dist/${f} exists`, fileExists);
  if (fileExists) {
    const content = await readDist(f);
    assert(
      `dist/${f} starts with the discovery header`,
      content.startsWith(DISCOVERY_HEADER),
      `first line is:\n        ${content.split('\n')[0]}`,
    );
    assert(
      `dist/${f} contains llms.txt URL`,
      content.includes(`${canonicalRoot}llms.txt`),
    );
    assert(
      `dist/${f} contains llms-full.txt URL`,
      content.includes(`${canonicalRoot}llms-full.txt`),
    );
  }
}

// Generated reference components must survive machine output, not just HTML.
if (docset.status === 'current' && await exists('reference/breg-api.md')) {
  const normalize = (line) => line.replace(/\s*\|\s*/g, '|').trim();
  const markdown = await readDist('reference/breg-api.md');
  const full = corpusContents.get('llms-full.txt') ?? '';
  for (const [source, id] of [['breg-api', 'problem-codes'], ['breg-events', 'headers']]) {
    const tables = JSON.parse(await readFile(resolve(here, `../src/data/generated/${source}.json`), 'utf8'));
    const table = tables.find((entry) => entry.id === id);
    const expected = normalize(`| ${table.rows[0].join(' | ')} |`);
    for (const [label, content] of [['Markdown twin', markdown], ['full corpus', full]]) {
      assert(`${label} preserves ${source}/${id} generated row`,
        content.split('\n').some((line) => normalize(line) === expected), expected);
    }
  }
  assert('Markdown twin expands API and event reference components',
    !/<(?:Api|Event)ReferenceTable\b/.test(markdown));
}

// ---- 6. Per-page .md file title heading ----
const archFile = 'explanation/architecture.md';
if (await exists(archFile)) {
  const arch = await readDist(archFile);
  assert(
    'dist/explanation/architecture.md has an H1 heading',
    /^# .+/m.test(arch),
    'no H1 heading found',
  );
  assert(
    'dist/explanation/architecture.md has a description blockquote',
    /^> .+/m.test(arch),
    'no description blockquote found',
  );
}

// ---- 7. Exhaustive coverage: every real page has a sibling .md ----
// Walk dist/ for index.html files and require a matching .md for each, so a
// page that silently loses its Markdown twin fails the build instead of
// passing on the sampled checks above. Redirect stubs (meta-refresh) and the
// built-in 404 have no docs entry and thus no .md, so they are skipped, exactly
// mirroring the is404/redirect handling in the .astro components.
// starlight-openapi injects the API reference operation pages as virtual routes
// (not docs content-collection entries), so they have no per-page .md twin. They
// are excluded from the llms corpus (reference/apis/** in astro.config.mjs) and
// from this coverage check.
const pageDirs = await findPageDirs();
const pageTwins = [];
let covered = 0;
let skipped = 0;
for (const dir of pageDirs) {
  if (dir === '404') {
    skipped += 1;
    continue;
  }
  if (isGeneratedApiDir(dir)) {
    skipped += 1; // plugin-generated API route, no backing .md by design
    continue;
  }
  const html = await readDist(`${dir ? `${dir}/` : ''}index.html`);
  if (/http-equiv=["']?refresh/i.test(html)) {
    skipped += 1; // redirect stub, no backing page
    continue;
  }
  const mdRel = rootDirs.has(dir) ? `${dir ? `${dir}/` : ''}index.md` : `${dir}.md`;
  const hasTwin = await exists(mdRel);
  assert(`page /${dir}${dir ? '/' : ''} has ${mdRel}`, hasTwin);
  covered += 1;
  // A docset mounted below this tree has its own llms.txt.
  const isMounted = [...rootDirs].some((root) => root && (dir === root || dir.startsWith(`${root}/`)));
  if (hasTwin && !isMounted) pageTwins.push(mdRel);
}
console.log(`  ..  ${covered} pages checked for .md coverage (${skipped} redirect/404 stubs skipped)`);

// ---- 8. Markdown files without an HTML page are parts of a page ----
const twins = new Set(pageTwins);
const mounted = [...rootDirs].filter(Boolean).map((root) => `${root}/`);
const partFiles = (await readdir(distDir, { recursive: true, withFileTypes: true }))
  .filter((entry) => entry.isFile() && entry.name.endsWith('.md'))
  .map((entry) => relative(distDir, resolve(entry.parentPath, entry.name)).split(sep).join('/'))
  .filter((file) => !twins.has(file) && !mounted.some((root) => file.startsWith(root)));
const problemsOfParts = partProblems(await Promise.all(partFiles.map(async (file) => {
  const page = `${file.split('/').slice(0, -1).join('/')}.md`;
  return { file, content: await readDist(file), page: twins.has(page) ? await readDist(page) : undefined };
})));
assert(
  `the ${partFiles.length} Markdown files without an HTML page are linked parts of a page`,
  problemsOfParts.length === 0,
  problemsOfParts.join('\n        '),
);

// ---- 9. llms.txt lists the pages of this docset and their parts, except the
// pages of single commands, which the page of their program leads to ----
if (corpusPresent[0]) {
  const index = corpusContents.get('llms.txt');
  const commandPages = pageTwins.filter((file) => isCommandPage(file.replace(/\.md$/, '')));
  const pages = [...pageTwins, ...partFiles].filter((file) => !commandPages.includes(file));
  const commandReference = pageTwins.filter((file) => file.startsWith('reference/cli'));
  const unreachable = unreachableCommandPages(
    new Map(await Promise.all(commandReference.map(async (file) => [file, await readDist(file)]))),
  );
  assert(
    `the ${commandPages.length} pages of single commands are reached from the page of their program`,
    unreachable.length === 0,
    `no link leads to ${unreachable.join(', ')}`,
  );
  const problems = pageIndexProblems(index, { root: canonicalRoot, pages, corpora: corpusFiles });
  assert(
    `llms.txt lists all ${pages.length} pages once, with links that stay in ${canonicalRoot}`,
    problems.length === 0,
    problems.join('\n        '),
  );
  assert(`llms.txt says that it describes ${docset.label}`, index.split('\n').includes(describedVersion(docset)));
  const size = versionIndexLength(index, canonicalRoot);
  assert(`llms.txt stays below ${INDEX_CHARACTERS} characters in a version`, size < INDEX_CHARACTERS,
    `it has ${size}. Shorten descriptions, or give a long section its own part`);
}

// ---- Summary ----
console.log(`\ncheck-llms: ${passed} passed, ${failed} failed`);
if (failed > 0) {
  process.exit(1);
}

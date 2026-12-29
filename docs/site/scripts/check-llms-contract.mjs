import { stat } from 'node:fs/promises';

import { isCommandPage } from '../src/lib/llms-index.mjs';

const productCorpusRequirements = Object.freeze({
  'registry-manifest': Object.freeze({
    label: 'Registry Manifest',
    pattern: /Registry Manifest/i,
  }),
  'registry-evidence': Object.freeze({
    label: 'Registry Evidence',
    pattern: /Registry Evidence/i,
  }),
  'registry-relay': Object.freeze({
    label: 'Registry Relay',
    pattern: /registry.relay/i,
  }),
  'registry-notary': Object.freeze({
    label: 'Registry Notary',
    pattern: /registry.notary/i,
  }),
});

/**
 * Resolve the docset represented by a built tree. DOCS_DOCSET is authoritative
 * for archive builds; otherwise the public base identifies mounted builds such
 * as /dev/. A root build without either selector is the current source tree.
 *
 * @param {{ current: string, docsets: Array<{ id: string, path: string }> }} manifest
 * @param {{ DOCS_DOCSET?: string, DOCS_PUBLIC_BASE?: string }} env
 */
export function checkedDocset(manifest, env = process.env) {
  if (env.DOCS_DOCSET) {
    const explicit = manifest.docsets.find(({ id }) => id === env.DOCS_DOCSET);
    if (!explicit) throw new Error(`selected docs docset "${env.DOCS_DOCSET}" not found`);
    return explicit;
  }

  const publicBase = `/${String(env.DOCS_PUBLIC_BASE || '/')
    .replace(/^\/+|\/+$/g, '')}/`.replace(/^\/\/$/, '/');
  return manifest.docsets.find(({ path }) => path === publicBase)
    ?? manifest.docsets.find(({ id }) => id === manifest.current)
    ?? (() => { throw new Error(`current docs docset "${manifest.current}" not found`); })();
}

/** @param {{ products?: Record<string, unknown> }} docset */
export function corpusRequirements(docset) {
  return Object.entries(productCorpusRequirements)
    .filter(([product]) => Boolean(docset.products?.[product]))
    .map(([product, requirement]) => product === 'registry-evidence' && docset.status === 'archived'
      ? { label: 'Evidence Gateway', pattern: /Evidence Gateway/i }
      : requirement);
}

/**
 * Representative Markdown endpoints for the selected docset. Current builds
 * sample retained products. Historical builds that declare Relay keep checking
 * the original Relay product and tutorial endpoints from that archive source.
 *
 * @param {{ status: string, products?: Record<string, unknown> }} docset
 */
export function sampleMarkdownFiles(docset) {
  // The AGENTS.md of a new registry project sends its reader to the configure pages.
  const files = [
    'configure/breg.md',
    'configure/run-a-project-with-rstack-dev.md',
    'explanation/architecture.md',
    'index.md',
  ];
  if (docset.products?.['registry-manifest']) files.push('products/registry-manifest.md');
  if (docset.products?.['registry-evidence']) files.push('products/registry-evidence.md');
  if (docset.products?.['registry-relay']) {
    files.push('products/registry-relay.md');
    files.push('tutorials/publish-governed-sqlite-registry.md');
  } else if (docset.status === 'current') {
    files.push('tutorials/first-breg.md');
  }
  return files;
}

/**
 * Problems of the page index in llms.txt, compared with the built files. Every
 * link must stay below `root`, so the index of one version never sends a
 * reader to another one.
 *
 * @param {string} index
 * @param {{ root: string, pages: string[], corpora: string[] }} built
 */
export function pageIndexProblems(index, { root, pages, corpora }) {
  const problems = [];
  const listed = new Map();
  for (const [, target] of index.matchAll(/^- \[.*?\]\((\S+?)\)/gm)) {
    if (!target.startsWith(root)) {
      problems.push(`${target} leaves ${root}`);
      continue;
    }
    const file = target.slice(root.length);
    listed.set(file, (listed.get(file) ?? 0) + 1);
  }
  const known = new Set([...pages, ...corpora]);
  for (const [file, count] of listed) {
    if (count > 1) problems.push(`${file} is listed ${count} times`);
    if (!known.has(file)) problems.push(`${file} is listed but was not built`);
  }
  for (const page of pages) {
    if (!listed.has(page)) problems.push(`${page} was built but is not listed`);
  }
  return problems;
}

/** Web tools for AI agents cut a file at about 100,000 characters. */
export const INDEX_CHARACTERS = 100_000;
const PART_CHARACTERS = 60_000;

/**
 * Command pages that no chain of links from the page of their program reaches.
 * The index leaves them out, so these links are the only way to them.
 *
 * @param {Map<string, string>} pages Markdown of all pages below reference/cli/, by file
 */
export function unreachableCommandPages(pages) {
  const reached = new Set();
  const waiting = [...pages.keys()].filter((file) => !isCommandPage(file.replace(/\.md$/, '')));
  while (waiting.length > 0) {
    const file = waiting.pop();
    if (reached.has(file)) continue;
    reached.add(file);
    for (const [, target] of pages.get(file).matchAll(/\]\((\.[^)#\s]*)/g)) {
      const linked = new URL(target, `https://docs.invalid/${file}`).pathname.slice(1).replace(/\/$/, '.md');
      if (pages.has(linked) && linked.startsWith(file.replace(/\.md$/, '/'))) waiting.push(linked);
    }
  }
  return [...pages.keys()].filter((file) => !reached.has(file));
}

/**
 * Problems of the Markdown files that have no HTML page. Each one is a part of
 * a long page, so that page has to link it, and one request has to read it.
 *
 * @param {Array<{ file: string, content: string, page: string | undefined }>} parts
 *   `page` is the Markdown twin of the page above the part
 */
export function partProblems(parts) {
  return parts.flatMap(({ file, content, page }) => {
    const [folder, name] = file.split('/').slice(-2);
    return [
      ...(page?.includes(`](./${folder}/${name})`) ? [] : [`${file} is not linked from the page it is a part of`]),
      ...(content.length < PART_CHARACTERS ? [] : [`${file} has ${content.length} characters`]),
    ];
  });
}

/**
 * Size of an index with the longer addresses of a version, so that a pull
 * request finds an index that would be too long in the next release.
 *
 * @param {string} index
 * @param {string} root
 */
export function versionIndexLength(index, root) {
  return index.replaceAll(`](${root}`, '](https://docs.registrystack.org/v/00.00.00/').length;
}

/**
 * The full and small corpora open each page with an H1. The index in llms.txt
 * links the Markdown twin of a page.
 *
 * @param {string} content
 * @param {{ title: string, mdRel: string }} page
 * @param {string} root
 */
export function namesDraftPage(content, page, root) {
  return content.split('\n').includes(`# ${page.title}`) || content.includes(`](${root}${page.mdRel})`);
}

/** @param {string} path */
export async function isRegularFile(path) {
  try {
    return (await stat(path)).isFile();
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return false;
    throw error;
  }
}

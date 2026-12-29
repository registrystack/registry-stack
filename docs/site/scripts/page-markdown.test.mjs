// Unit tests for the per-page Markdown helpers (src/lib/page-markdown.ts).
// Run with `npm test` (node --test). All assertions run offline: no Astro
// runtime, no content collection, no network access required.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { resolve, dirname } from 'node:path';

// Load the real helpers from src/lib/page-markdown.ts. The project runs tests
// with plain `node --test` (no transpiler), so we read the .ts source, strip
// the TypeScript-only type annotations with a minimal regex, and import it as
// an ES module via a data: URL. This keeps the test offline and dependency-free
// while still exercising the actual source (no drift-prone re-implementation).
// Mirrors the loader in md-href.test.mjs.
const here = dirname(fileURLToPath(import.meta.url));
const srcPath = resolve(here, '../src/lib/page-markdown.ts');
const publishedPagesPath = resolve(here, '../src/lib/published-pages.ts');
const routePaths = ['../src/pages/[...slug].md.ts', '../src/routes/llms.txt.ts'].map((path) => resolve(here, path));
const jsSource = readFileSync(srcPath, 'utf8')
  .replace(/^\/\*\*[\s\S]*?\*\//gm, '')       // remove JSDoc block comments
  .replace(/:\s*string\s*\|\s*undefined/g, '') // ": string | undefined" annotations
  .replace(/:\s*string\[\]/g, '')              // ": string[]" annotations
  .replace(/:\s*string/g, '');                 // ": string" annotations

const dataUrl = 'data:text/javascript,' + encodeURIComponent(jsSource);
const {
  DISCOVERY_HEADER,
  discoveryHeaderForBase,
  entrySlugToOutputPath,
  buildPageMarkdown,
} = await import(dataUrl);

test('Markdown pages and the page index exclude Starlight draft entries', () => {
  for (const path of routePaths) {
    assert.match(readFileSync(path, 'utf8'), /await publishedPages\(\)/, path);
  }
  assert.match(
    readFileSync(publishedPagesPath, 'utf8'),
    /getCollection\('docs', \(\{ data \}\) => !data\.draft\)/,
    'expected the docs collection query to reject data.draft entries',
  );
});

// ---- buildPageMarkdown ----

test('markdown output starts with the discovery header', () => {
  const out = buildPageMarkdown('My Title', undefined, 'Body text.');
  assert.ok(
    out.startsWith(DISCOVERY_HEADER),
    `expected output to start with the discovery header; got:\n${out.slice(0, 200)}`,
  );
});

test('discovery header contains llms.txt and llms-full.txt URLs', () => {
  const out = buildPageMarkdown('Title', undefined, 'Body.');
  assert.ok(out.includes('https://docs.registrystack.org/llms.txt'), 'missing llms.txt URL');
  assert.ok(out.includes('https://docs.registrystack.org/llms-full.txt'), 'missing llms-full.txt URL');
});

test('discovery header follows the production public base', () => {
  const expected = discoveryHeaderForBase('/dev/');
  const out = buildPageMarkdown('Title', undefined, 'Body.', '/dev/');
  assert.ok(out.startsWith(expected));
  assert.ok(out.includes('https://docs.registrystack.org/dev/llms.txt'));
  assert.ok(out.includes('https://docs.registrystack.org/dev/llms-full.txt'));
  assert.ok(!out.includes('https://docs.registrystack.org/llms.txt'));
});

test('title is rendered as an H1 heading', () => {
  const out = buildPageMarkdown('Architecture overview', undefined, 'Body.');
  assert.ok(out.includes('\n# Architecture overview\n'), 'title heading not found');
});

test('description is rendered as a blockquote when present', () => {
  const out = buildPageMarkdown('Title', 'A short description.', 'Body.');
  assert.ok(out.includes('\n> A short description.\n'), 'description blockquote not found');
});

test('no description blockquote when description is undefined', () => {
  const out = buildPageMarkdown('Title', undefined, 'Body.');
  assert.ok(!out.includes('\n> '), 'unexpected blockquote when description absent');
});

test('no description blockquote when description is empty string', () => {
  const out = buildPageMarkdown('Title', '', 'Body.');
  // Empty string is falsy: no blockquote expected.
  assert.ok(!out.includes('\n> '), 'unexpected blockquote when description is empty');
});

test('links from a Flow Markdown page stay in the same docset as the HTML journey', () => {
  const code = '`[check](../other/)`\n\n```md\n[example](./sample/)\n```';
  const source = '[edit](../../configure/flow/#test) [next](../next/) ![plan](./plan.svg)\n'
    + '[here](#this) [external](https://example.org/docs)\n\n' + code;
  for (const base of ['/', '/dev/', '/v/0.62.0/']) {
    const out = buildPageMarkdown('Flow', undefined, source, base, 'start/flow');
    const html = new URL(base + 'start/flow/', 'https://docs.example');
    const file = new URL(base + 'start/flow.md', html);
    for (const ref of ['edit', 'next', 'plan', 'external']) {
      const target = (text) => text.split('[' + ref + '](')[1].split(')')[0];
      assert.equal(new URL(target(out), file).href, new URL(target(source), html).href);
    }
    assert.ok(out.includes('[here](#this)'));
    assert.ok(out.endsWith(code));
  }
});

test('links keep their directory for root and nested index Markdown files', () => {
  const link = '[guide](./guide/)';
  assert.ok(buildPageMarkdown('Title', undefined, link, '/dev/', 'index').endsWith(link));
  const section = buildPageMarkdown('Title', undefined, link, '/dev/', 'start/index');
  assert.ok(section.endsWith('[guide](./start/guide/)'));
  assert.ok(buildPageMarkdown('Title', undefined, link, '/dev/').endsWith(link));
});

test('raw body content is included verbatim', () => {
  const body = 'Some **markdown** content.\n\n## Sub-heading\n\nMore text.';
  const out = buildPageMarkdown('Title', 'Desc.', body);
  assert.ok(out.includes(body), 'body content not found in output');
});

test('full output structure: header + title + description + body', () => {
  const out = buildPageMarkdown('My Page', 'Summary here.', 'Page body.');
  const lines = out.split('\n');
  // First line is the first line of the discovery header.
  assert.equal(lines[0], 'Registry stack documentation: machine-readable Markdown.');
  // Title heading appears after header.
  assert.ok(out.indexOf('# My Page') > out.indexOf(DISCOVERY_HEADER));
  // Description blockquote appears after title.
  assert.ok(out.indexOf('> Summary here.') > out.indexOf('# My Page'));
  // Body appears after description.
  assert.ok(out.indexOf('Page body.') > out.indexOf('> Summary here.'));
});

test('body keeps its text and code without MDX comments and imports', () => {
  const kept = [
    '## Heading',
    '',
    'Import lines matter. Write `{/* a note */}` in MDX.',
    '',
    '```mdx',
    "import Tabs from './Tabs.astro';",
    '{/* shown to the reader */}',
    '```',
    '',
    '- A list item:',
    '',
    '  ```python',
    '  import os',
    '  ```',
  ].join('\n');
  const body = [
    "import Tabs from './Tabs.astro';",
    "import { Card } from '../Card.astro';",
    '',
    kept.replace('MDX.\n', 'MDX.{/* inline */}\n\n{/* Evidence: one;\n    two. */}\n{/* TODO[evidence]: three. */}\n'),
    '',
    '{/* Evidence: last. */}',
  ].join('\n');
  const out = buildPageMarkdown('Title', undefined, body);
  assert.equal(out.slice(out.indexOf('## Heading')), kept);
  assert.ok(out.endsWith(`# Title\n\n${kept}`), out);
});

// ---- entrySlugToOutputPath ----

test('root index maps to "index"', () => {
  assert.equal(entrySlugToOutputPath('index'), 'index');
});

test('nested page slug passes through unchanged', () => {
  assert.equal(entrySlugToOutputPath('explanation/architecture'), 'explanation/architecture');
});

test('product index slug strips trailing /index', () => {
  assert.equal(entrySlugToOutputPath('products/registry-relay/index'), 'products/registry-relay');
});

test('product sub-page slug passes through unchanged', () => {
  assert.equal(
    entrySlugToOutputPath('products/registry-relay/configuration'),
    'products/registry-relay/configuration',
  );
});

test('deeply nested index slug strips trailing /index', () => {
  assert.equal(entrySlugToOutputPath('a/b/c/index'), 'a/b/c');
});

test('slug with "index" in the middle is not modified', () => {
  // Only a trailing /index segment should be stripped.
  assert.equal(entrySlugToOutputPath('index-page'), 'index-page');
  assert.equal(entrySlugToOutputPath('tutorials/index-guide'), 'tutorials/index-guide');
});

// Unit tests for the per-page Markdown helpers (src/lib/page-markdown.ts).
// Run with `npm test` (node --test). All assertions run offline: no Astro
// runtime, no content collection, no network access required.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import * as pages from '../src/lib/page-markdown.ts';

const { DISCOVERY_HEADER, discoveryHeaderForBase, entrySlugToOutputPath } = pages;
const routePath = new URL('../src/pages/[...slug].md.ts', import.meta.url);
const context = { entryId: 'tutorials/first-breg', label: 'v0.60.0' };
const buildPageMarkdown = (title, description, body, base = '/') =>
  pages.buildPageMarkdown(title, description, body, base, context);

test('per-page Markdown route excludes Starlight draft entries', () => {
  const routeSource = readFileSync(routePath, 'utf8');
  assert.match(
    routeSource,
    /getCollection\('docs', \(\{ data \}\) => !data\.draft\)/,
    'expected the docs collection query to reject data.draft entries',
  );
});

// ---- buildPageMarkdown ----

test('an already absolute URL preserves author escapes and parentheses', () => {
  const source = String.raw`[one](https://example.org/a_(b)/) [two](https://example.org/x\)/)`;
  assert.ok(buildPageMarkdown('Guide', undefined, source).endsWith(source));
});

test('Markdown destinations keep escaped parentheses, even inside a reference definition', () => {
  const out = buildPageMarkdown('Guide', undefined, String.raw`[next](../one\)two/)

[ref]: ../other\(page/`);
  assert.ok(out.includes('[next](https://docs.registrystack.org/tutorials/one%29two/)'));
  assert.ok(out.includes('[ref]: https://docs.registrystack.org/tutorials/other%28page/'));
});

test('author comments take precedence over markup they contain', () => {
  const out = buildPageMarkdown('Guide', undefined, 'A <!-- <a href="../ignored/"> --> B');
  assert.ok(out.endsWith('A  B'));
});

test('authoring imports are omitted while code samples are copied verbatim', () => {
  const sample = "import { Tabs, TabItem } from '@astrojs/starlight/components';";
  const example = ['```js', sample, '```'].join('\n');
  const out = buildPageMarkdown('Guide', undefined, [
    sample,
    "import QuickstartMeta from '../../../components/QuickstartMeta.astro';",
    "import reference from '../../../data/generated/breg-configuration.json';",
    "import { eventConfiguration } from '../../../lib/breg-event-reference.mjs';",
    'Read this.', example,
  ].join('\n'));
  assert.doesNotMatch(out, /import (?:QuickstartMeta|reference|\{ eventConfiguration)/);
  assert.equal(out.split(sample).length, 2);
  assert.ok(out.endsWith(example));
});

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

test('Markdown links resolve from the rendered directory, including under the development mount', () => {
  const body = [
    '[Next](../change-a-registry-with-an-action/#request "Review")',
    '[Checks](../../configure/breg-journeys/?mode=simple#run-a-schema-test)',
    '[Here](#step)',
    '[Example][1]',
    '[1]: <../two words/> "Read this"',
    '![Diagram](../../images/licence.svg)',
    '[External](https://example.org/path)',
    '[Write](mailto:hello@example.org)',
  ].join('\n\n');
  for (const base of ['/', '/dev/', '/v/0.60.0/']) {
    const root = 'https://docs.registrystack.org' + base;
    const output = buildPageMarkdown('Contact', undefined, body, base);
    assert.ok(output.includes('[Next](' + root + 'tutorials/change-a-registry-with-an-action/#request "Review")'));
    assert.ok(output.includes('[Checks](' + root + 'configure/breg-journeys/?mode=simple#run-a-schema-test)'));
    assert.ok(output.includes('[Here](' + root + 'tutorials/first-breg/#step)'));
    assert.ok(output.includes('[1]: <' + root + 'tutorials/two%20words/> "Read this"'));
    assert.ok(output.includes('![Diagram](' + root + 'images/licence.svg)'));
    assert.ok(output.includes('[External](https://example.org/path)'));
    assert.ok(output.includes('[Write](mailto:hello@example.org)'));
  }
});

test('reader-facing Markdown omits author notes while code, inline examples and titles keep their bytes', () => {
  const code = ['~~~md', '[Code](../same/)', '{/* part of a sample */}', '~~~'].join('\n');
  const inline = '`[literal](../same/) {/* demo */}`';
  const body = [
    'One {/* internal note */}two',
    '{/* Evidence: written for authors\n   and not the reader. */}',
    code,
    inline,
    '[../same/](../same/ "Example ../same/")',
    '<dd>See <a href="../next/#part">the next task</a>.</dd>',
  ].join('\n\n');
  const out = buildPageMarkdown('Contact', undefined, body);
  assert.doesNotMatch(out, /internal note|written for authors/);
  assert.ok(out.includes(code));
  assert.ok(out.includes(inline));
  assert.ok(out.includes('[../same/](https://docs.registrystack.org/tutorials/same/ "Example ../same/")'));
  assert.ok(out.includes('<a href="https://docs.registrystack.org/tutorials/next/#part">'));
});

test('a copied document identifies its own release and exact HTML address', () => {
  const page = buildPageMarkdown('Contact', 'Description', 'Body.');
  assert.match(page, /Registry Stack v0\.60\.0/);
  assert.ok(page.includes('https://docs.registrystack.org/tutorials/first-breg/'));
  const home = pages.buildPageMarkdown('Home', undefined, '[First](./tutorials/first-breg/)', '/dev/', {
    entryId: 'index', label: 'Development (unreleased)',
  });
  assert.match(home, /Development \(unreleased\)/);
  assert.ok(home.includes('https://docs.registrystack.org/dev/tutorials/first-breg/'));
  assert.doesNotMatch(home, /\/index\/|v0\.60\.0/);
});

test('a reader can retrieve a single guide in the selected docset before fetching the corpus', () => {
  const index = pages.documentationIndex('/dev/', 'Development (unreleased)');
  assert.ok(index.startsWith(discoveryHeaderForBase('/dev/')));
  assert.match(index, /Development \(unreleased\)/);
  for (const slug of ['tutorials/first-breg', 'tutorials/first-evidence-assertion', 'start/casework', 'configure/breg-journeys', 'operate/breg']) {
    assert.ok(index.includes('https://docs.registrystack.org/dev/' + slug + '.md'), slug);
  }
});

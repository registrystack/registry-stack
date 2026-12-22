import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildPageMarkdown } from '../src/lib/page-markdown.ts';
import { chapterSeparator, linkChapters } from '../src/lib/markdown-corpus.ts';

const base = '/dev/';
const label = 'Development (unreleased)';
const guide = (entryId, description) => buildPageMarkdown('Reference', description, '', base, { entryId, label });
const intro = '<SYSTEM>Documentation</SYSTEM>';
const entry = (description, body) => ['# Reference', '> ' + description, body].join('\n\n');

test('each rendered chapter keeps its own link base and release, including repeated titles', () => {
  const code = '\n\n```md\n[unchanged](../task/)\n```';
  const source = [
    intro, entry('Second', '[step](../task/)' + code), entry('First', '[more](#access)'),
  ].join(chapterSeparator);
  const out = linkChapters(source, [guide('configure/one', 'First'), guide('operate/two', 'Second')], base, label);
  assert.ok(out.includes('Registry Stack Development (unreleased)'));
  assert.ok(out.includes('[Read this page in HTML](https://docs.registrystack.org/dev/operate/two/)'));
  assert.ok(out.includes('[step](https://docs.registrystack.org/dev/operate/task/)'));
  assert.ok(out.includes('[more](https://docs.registrystack.org/dev/configure/one/#access)'));
  const [, second, first] = out.split(/^# Reference$/m);
  assert.ok(second.includes('/dev/operate/two/'));
  assert.ok(!second.includes('/dev/configure/one/'));
  assert.ok(first.includes('/dev/configure/one/'));
  assert.ok(first.includes('Registry Stack Development (unreleased)'));
  assert.ok(out.includes(code));
  assert.ok(!out.includes(chapterSeparator));
  assert.ok(!out.includes('<SYSTEM>'));
});

test('the individual guide can reuse the rendered table or tabs without exposing an MDX invocation', () => {
  const chapters = [intro, entry('Guide', '[Editor](../editor/)'), entry('Other', 'Body')].join(chapterSeparator);
  const raw = guide('configure/trial', 'Guide') + '\n<QuickstartMeta prerequisites={items} />\n<Tabs>\n';
  const plain = guide('start/plain', 'Other') + '\n```md\n<QuickstartMeta />\n```';
  const rendered = new Map();
  linkChapters(chapters, [plain, raw], base, label, rendered);
  const linked = rendered.get(raw);
  assert.ok(linked?.includes('Registry Stack ' + label));
  assert.ok(linked.includes('[Editor](https://docs.registrystack.org/dev/configure/editor/)'));
  assert.ok(!linked.includes('<QuickstartMeta'));
  assert.ok(!rendered.has(plain));
});

test('an abridged export may omit pages, but never guesses an ambiguous or missing citation', () => {
  const source = [intro, entry('Same', '[step](../task/)')].join(chapterSeparator);
  const a = guide('one/a', 'Same');
  const b = guide('two/b', 'Same');
  assert.throws(() => linkChapters(source, [a, b], base, label), /unique source/);
  assert.throws(() => linkChapters(source, [], base, label), /unique source/);
  assert.throws(() => linkChapters(intro, [a], base, label), /chapter/);
});

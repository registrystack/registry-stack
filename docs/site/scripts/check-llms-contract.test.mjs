import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';
import { test } from 'node:test';

import {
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
import { TOOL_ADVICE } from '../src/lib/llms-index.mjs';

const manifest = {
  current: 'latest',
  docsets: [
    {
      id: 'latest',
      path: '/dev/',
      status: 'current',
      products: {
        'registry-manifest': {},
        'registry-evidence': {},
      },
    },
    {
      id: 'v0.38.0',
      path: '/v/0.38.0/',
      status: 'archived',
      products: {
        'registry-manifest': {},
        'registry-evidence': {},
        'registry-relay': {},
      },
    },
    {
      id: 'v0.12.2',
      path: '/v/0.12.2/',
      status: 'archived',
      products: {
        'registry-manifest': {},
        'registry-evidence': {},
        'registry-relay': {},
        'registry-notary': {},
      },
    },
  ],
};

test('current corpus contract samples retained products', () => {
  const docset = checkedDocset(manifest, { DOCS_PUBLIC_BASE: '/dev/' });
  assert.equal(docset.id, 'latest');
  assert.deepEqual(
    corpusRequirements(docset).map(({ label }) => label),
    ['Registry Manifest', 'Registry Evidence'],
  );
  assert.deepEqual(sampleMarkdownFiles(docset), [
    'configure/breg.md',
    'configure/run-a-project-with-rstack-dev.md',
    'explanation/architecture.md',
    'index.md',
    'products/registry-manifest.md',
    'products/registry-evidence.md',
    'tutorials/first-breg.md',
  ]);
});

test('historical Relay docset keeps its original Relay corpus checks', () => {
  const docset = checkedDocset(manifest, { DOCS_DOCSET: 'v0.38.0' });
  assert.deepEqual(
    corpusRequirements(docset).map(({ label }) => label),
    ['Registry Manifest', 'Evidence Gateway', 'Registry Relay'],
  );
  assert.ok(sampleMarkdownFiles(docset).includes('products/registry-relay.md'));
  assert.ok(sampleMarkdownFiles(docset).includes('tutorials/publish-governed-sqlite-registry.md'));
});

// check-llms.mjs runs on /dev/ and on both trees of a release, so a file named
// here exists at each address the text gives.
test('every documentation file that AGENTS.md of a registry project names is checked in each tree', async () => {
  const source = new URL('../../../crates/registry-bregctl/src/agent_rules.rs', import.meta.url);
  const text = (await readFile(source, 'utf8')).match(/const TEXT: &str = "([\s\S]+?)";/)[1];
  assert.deepEqual(text.match(/https:[^`]+/g), [
    'https://docs.registrystack.org/v/VERSION/',
    'https://docs.registrystack.org/dev/',
    'https://docs.registrystack.org/',
  ]);
  const pages = ['configure/run-a-project-with-rstack-dev.md', 'configure/breg.md'];
  assert.deepEqual([...text.matchAll(/`([\w/-]+\.(?:md|txt))`/g)].map(([, file]) => file), ['llms.txt', ...pages]);
  const checked = sampleMarkdownFiles(checkedDocset(manifest, {}));
  for (const page of pages) assert.ok(checked.includes(page), page);
});

test('the advice in llms.txt says the same as AGENTS.md of a registry project', async () => {
  const source = new URL('../../../crates/registry-bregctl/src/agent_rules.rs', import.meta.url);
  const text = await readFile(source, 'utf8');
  const shared = [
    '`https://docs.registrystack.org/v/VERSION/`',
    '`https://docs.registrystack.org/dev/`',
    'Start with `service.yaml`',
    'It names the roles and the project of each product.',
    '`configure/run-a-project-with-rstack-dev.md`',
    'Where a check disagrees with a page, the check is right.',
    'Ask a person before you widen who can read or change data.',
  ];
  for (const words of shared) {
    assert.ok(text.includes(words), `agent_rules.rs: ${words}`);
    assert.ok(TOOL_ADVICE.includes(words), `llms.txt: ${words}`);
  }
  assert.equal(TOOL_ADVICE.match(/^- /gm).length, 5);
});

test('older historical docset keeps its Registry Notary corpus check', () => {
  const docset = checkedDocset(manifest, { DOCS_DOCSET: 'v0.12.2' });
  assert.deepEqual(
    corpusRequirements(docset).map(({ label }) => label),
    ['Registry Manifest', 'Evidence Gateway', 'Registry Relay', 'Registry Notary'],
  );
});

test('regular-file check rejects redirect directories', async (t) => {
  const root = await mkdtemp(resolve(tmpdir(), 'registry-llms-contract-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(resolve(root, 'redirect.md'));
  await writeFile(resolve(root, 'page.md'), '# Page\n');

  assert.equal(await isRegularFile(resolve(root, 'page.md')), true);
  assert.equal(await isRegularFile(resolve(root, 'redirect.md')), false);
  assert.equal(await isRegularFile(resolve(root, 'missing.md')), false);
});

const versionRoot = 'https://docs.registrystack.org/v/0.99.0/';
const pageIndex = (...targets) => [
  '# Registry stack docs',
  '',
  '## Documentation Sets',
  '',
  `- [Complete documentation](${versionRoot}llms-full.txt): everything`,
  '',
  '## Start',
  '',
  ...targets.map((target) => `- [Page](${target}): text`),
].join('\n');
const builtFiles = {
  root: versionRoot,
  pages: ['index.md', 'start/adopt.md'],
  corpora: ['llms-full.txt'],
};

test('an index that names each page once has no problems', () => {
  const index = pageIndex(`${versionRoot}index.md`, `${versionRoot}start/adopt.md`);
  assert.deepEqual(pageIndexProblems(index, builtFiles), []);
});

test('the index check names a page that is missing, unknown or listed twice', () => {
  const index = pageIndex(
    `${versionRoot}index.md`,
    `${versionRoot}index.md`,
    `${versionRoot}start/gone.md`,
  );
  assert.deepEqual(pageIndexProblems(index, builtFiles), [
    'index.md is listed 2 times',
    'start/gone.md is listed but was not built',
    'start/adopt.md was built but is not listed',
  ]);
});

test('the index check refuses a link that leaves the version', () => {
  const index = pageIndex(
    `${versionRoot}index.md`,
    `${versionRoot}start/adopt.md`,
    'https://docs.registrystack.org/start/adopt.md',
  );
  assert.deepEqual(pageIndexProblems(index, builtFiles), [
    'https://docs.registrystack.org/start/adopt.md leaves https://docs.registrystack.org/v/0.99.0/',
  ]);
});

test('a command page has to be reached by links from the page of its program', () => {
  const pages = new Map([
    ['reference/cli.md', '[`tool`](./cli/tool/) [`other`](./cli/other/)'],
    ['reference/cli/tool.md', '| [`data`](./tool/data/) | text |'],
    ['reference/cli/tool/data.md', '| [`import`](./data/import/) | text |'],
    ['reference/cli/tool/data/import.md', '# import'],
    ['reference/cli/other.md', '[`import`](./tool/data/import/)'],
  ]);
  assert.deepEqual(unreachableCommandPages(pages), []);
  pages.set('reference/cli/tool/data.md', '# data');
  assert.deepEqual(unreachableCommandPages(pages), ['reference/cli/tool/data/import.md']);
});

test('a part of a page is linked from that page and fits one request', () => {
  const page = '- [Actions](./keys/registry-yaml-actions.md): text';
  const file = 'reference/keys/registry-yaml-actions.md';
  assert.deepEqual(partProblems([{ file, content: '# Actions', page }]), []);
  assert.deepEqual(partProblems([{ file, content: '# Actions', page: undefined }]), [
    `${file} is not linked from the page it is a part of`,
  ]);
  assert.deepEqual(partProblems([{ file, content: 'x'.repeat(60_000), page }]), [
    `${file} has 60000 characters`,
  ]);
});

test('the size of an index is counted with the addresses of a version', () => {
  const line = (root) => `- [Page](${root}index.md)`;
  assert.equal(
    versionIndexLength(line('https://docs.registrystack.org/dev/'), 'https://docs.registrystack.org/dev/'),
    line('https://docs.registrystack.org/v/00.00.00/').length,
  );
});

test('a draft page is found in each machine-readable file by the form that file uses', () => {
  const draft = { title: 'Not yet', mdRel: 'start/not-yet.md' };
  assert.equal(namesDraftPage(pageIndex(`${versionRoot}start/not-yet.md`), draft, versionRoot), true);
  assert.equal(namesDraftPage('# Not yet\n\nBody.', draft, versionRoot), true);
  assert.equal(namesDraftPage(pageIndex(`${versionRoot}start/adopt.md`), draft, versionRoot), false);
});

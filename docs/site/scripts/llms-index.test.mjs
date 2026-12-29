// Unit tests for the page index of /llms.txt (src/lib/llms-index.mjs).

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { describedVersion, pageIndexSections, withPageIndexRoute } from '../src/lib/llms-index.mjs';

const root = 'https://docs.registrystack.org/dev/';

test('the page index names every page but those of single commands, by the address of its Markdown twin', () => {
  const pages = [
    { id: 'reference', title: 'Reference', description: 'Look up keys.' },
    { id: 'index', title: 'Registry Stack', description: 'Start here.' },
    { id: 'reference/cli/bregctl/init', title: 'bregctl init', description: 'Create a project.' },
    { id: 'reference/cli/bregctl', title: 'bregctl', description: 'Generated syntax for bregctl.' },
    { id: 'start/adopt', title: 'Four ways to adopt', description: undefined },
    { id: 'privacy', title: 'Privacy', description: 'What this site\n  records.' },
  ];
  assert.equal(
    pageIndexSections(pages, root),
    [
      '## General',
      '',
      `- [Registry Stack](${root}index.md): Start here.`,
      `- [Privacy](${root}privacy.md): What this site records.`,
      '',
      '## Start',
      '',
      `- [Four ways to adopt](${root}start/adopt.md)`,
      '',
      '## Reference',
      '',
      `- [Reference](${root}reference.md): Look up keys.`,
      '',
      '## Command reference',
      '',
      'The page of a program links the pages of its commands.',
      '',
      `- [bregctl](${root}reference/cli/bregctl.md)`,
    ].join('\n'),
  );
});

test('the index says which version it describes', () => {
  assert.equal(
    describedVersion({ label: 'v0.63.0', status: 'archived' }),
    'This is the documentation of Registry Stack v0.63.0.',
  );
  assert.match(describedVersion({ label: 'Development (unreleased)', status: 'current' }), /unreleased.*main branch/);
});

test('a page in a folder without a set place is listed after the others', () => {
  const index = pageIndexSections([
    { id: 'archive/old', title: 'Old' },
    { id: 'tutorials/first', title: 'First' },
    { id: 'security/breg', title: 'Security' },
  ], root);
  assert.deepEqual(index.match(/^## .+$/gm), ['## Tutorials', '## Security', '## Archive']);
});

test('brackets and backslashes in a title do not end the link text', () => {
  assert.match(
    pageIndexSections([{ id: 'start/a', title: String.raw`Use [x] and \ here` }], root),
    /^- \[Use \\\[x\\\] and \\\\ here\]\(/m,
  );
});

// The plugin has no option for its /llms.txt text, so its route is exchanged
// before Astro sees it. Two routes for one file would be a collision.
function pluginInjecting(patterns) {
  return {
    name: 'fake',
    hooks: {
      setup({ addIntegration }) {
        addIntegration({
          name: 'fake',
          hooks: {
            'astro:config:setup'({ injectRoute }) {
              for (const pattern of patterns) injectRoute({ pattern, entrypoint: 'plugin' });
            },
          },
        });
      },
    },
  };
}

async function injectedRoutes(plugin) {
  const routes = [];
  let configured;
  plugin.hooks.setup({
    addIntegration: (integration) => {
      configured = integration.hooks['astro:config:setup']({
        injectRoute: (route) => routes.push(route),
      });
    },
  });
  await configured;
  return routes;
}

test('only the /llms.txt route of the plugin is replaced', async () => {
  const plugin = withPageIndexRoute(pluginInjecting(['/llms.txt', '/llms-full.txt']), 'ours');
  assert.deepEqual(await injectedRoutes(plugin), [
    { pattern: '/llms.txt', entrypoint: 'ours' },
    { pattern: '/llms-full.txt', entrypoint: 'plugin' },
  ]);
});

test('a plugin that no longer adds /llms.txt stops the build', async () => {
  const plugin = withPageIndexRoute(pluginInjecting(['/llms-full.txt']), 'ours');
  await assert.rejects(injectedRoutes(plugin), /llms\.txt/);
});

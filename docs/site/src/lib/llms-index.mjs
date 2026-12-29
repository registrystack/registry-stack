// The page index of /llms.txt, in the form described at https://llmstxt.org.
//
// starlight-llms-txt writes /llms.txt, /llms-full.txt and /llms-small.txt, but
// its /llms.txt links only the two corpus files and has no option for a page
// list. withPageIndexRoute hands that one route to src/routes/llms.txt.ts, so
// each file keeps a single owner.

import { entrySlugToOutputPath } from './page-markdown.ts';

const GENERAL = 'General';
const COMMANDS = 'Command reference';

// Reading order. A folder that is not named here follows in alphabetical order.
// The generated command pages come last.
const SECTION_ORDER = [
  GENERAL,
  'Start',
  'Tutorials',
  'Explanation',
  'Configure',
  'Operate',
  'Security',
  'Reference',
];

/** @param {string} section */
function sectionRank(section) {
  if (section === COMMANDS) return Infinity;
  const rank = SECTION_ORDER.indexOf(section);
  return rank === -1 ? SECTION_ORDER.length : rank;
}

/** @param {string} left @param {string} right */
function compareSections(left, right) {
  const [leftRank, rightRank] = [sectionRank(left), sectionRank(right)];
  return leftRank === rightRank ? compareText(left, right) : leftRank - rightRank;
}

/** @param {string} path @param {Set<string>} folders */
function sectionOf(path, folders) {
  if (`${path}/`.startsWith('reference/cli/')) return COMMANDS;
  const folder = path.split('/')[0];
  return folders.has(folder) ? `${folder[0].toUpperCase()}${folder.slice(1)}` : GENERAL;
}

/** @param {string} left @param {string} right */
function compareText(left, right) {
  if (left === right) return 0;
  return left < right ? -1 : 1;
}

/**
 * Whether a page describes one command of a program. The index lists the page
 * of the program, which links the pages of its commands.
 *
 * @param {string} path address below the docset root, without `.md`
 */
export function isCommandPage(path) {
  return /^reference\/cli\/[^/]+\/./.test(path);
}

/**
 * The line that says which version an index describes.
 *
 * @param {{ label: string, status: string }} docset
 */
export function describedVersion({ label, status }) {
  return status === 'current'
    ? 'This is the unreleased documentation of Registry Stack, built from the main branch.'
    : `This is the documentation of Registry Stack ${label}.`;
}

/**
 * Short advice above the page index, for a tool that writes configuration. It
 * says the same as crates/registry-platform-config/src/starter.rs.
 */
export const TOOL_ADVICE = `If you write configuration for a user:

- Run \`rstack --version\` or \`bregctl --version\` first. Read the documentation of that release at \`https://docs.registrystack.org/v/VERSION/\`, with its number in place of VERSION. For a nightly or development build, read \`https://docs.registrystack.org/dev/\`.
- Start with \`service.yaml\`. It names the roles and the project of each product. \`configure/run-a-project-with-rstack-dev.md\` explains it.
- Put the products that serve one office in one service, with one \`service.yaml\` and one \`dev.yaml\`. Each \`init\` command writes these files for its own product only.
- Run \`rstack dev check\` and the check of each product after every change. Where a check disagrees with a page, the check is right.
- Ask a person before you widen who can read or change data.`;

/**
 * One H2 section for each top-level folder and one for the command pages, with
 * a link to the Markdown twin of each page. The pages of single commands are
 * left out, and so is the description of a program, which only repeats its
 * title: web tools cut a file at about 100,000 characters.
 *
 * @param {Array<{ id: string, title: string, description?: string }>} pages
 * @param {string} root public address of this docset, with a trailing slash
 */
export function pageIndexSections(pages, root) {
  const folders = new Set(pages.filter(({ id }) => id.includes('/')).map(({ id }) => id.split('/')[0]));
  /** @type {Map<string, Array<{ path: string, line: string }>>} */
  const sections = new Map();
  for (const { id, title, description } of pages) {
    const path = entrySlugToOutputPath(id);
    if (isCommandPage(path)) continue;
    const section = sectionOf(path, folders);
    const label = title.replace(/[[\]\\]/g, '\\$&');
    const summary = description && !id.startsWith('reference/cli/') ? `: ${description.replace(/\s+/g, ' ').trim()}` : '';
    const entries = sections.get(section) ?? [];
    entries.push({ path: path === 'index' ? '' : path, line: `- [${label}](${root}${path}.md)${summary}` });
    sections.set(section, entries);
  }
  return [...sections]
    .sort(([left], [right]) => compareSections(left, right))
    .flatMap(([section, entries]) => [
      `## ${section}\n`,
      ...(section === COMMANDS ? ['The page of a program links the pages of its commands.\n'] : []),
      `${entries.sort((left, right) => compareText(left.path, right.path)).map(({ line }) => line).join('\n')}\n`,
    ])
    .join('\n')
    .trimEnd();
}

/**
 * @typedef {{ pattern: string, entrypoint: string | URL, prerender?: boolean }} InjectedRoute
 */

/**
 * Let `entrypoint` answer /llms.txt instead of the plugin's own route. A second
 * route beside the injected one would be a collision, which Astro will refuse.
 *
 * @param {import('@astrojs/starlight/types').StarlightPlugin} plugin
 * @param {string | URL} entrypoint
 * @returns {import('@astrojs/starlight/types').StarlightPlugin}
 */
export function withPageIndexRoute(plugin, entrypoint) {
  const setup = plugin.hooks.setup;
  if (!setup) throw new Error(`${plugin.name} has no setup hook that adds /llms.txt`);
  return {
    ...plugin,
    hooks: {
      ...plugin.hooks,
      setup: (context) => setup({
        ...context,
        addIntegration: (integration) => {
          const configure = integration.hooks['astro:config:setup'];
          context.addIntegration({
            ...integration,
            hooks: {
              ...integration.hooks,
              'astro:config:setup': async (options) => {
                let replaced = false;
                await configure?.({
                  ...options,
                  injectRoute: (/** @type {InjectedRoute} */ route) => {
                    const isIndex = route.pattern === '/llms.txt';
                    replaced ||= isIndex;
                    options.injectRoute(isIndex ? { ...route, entrypoint } : route);
                  },
                });
                if (!replaced) throw new Error(`${plugin.name} no longer adds /llms.txt`);
              },
            },
          });
        },
      }),
    },
  };
}

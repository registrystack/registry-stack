import { parse, postprocess, preprocess } from 'micromark';
import { decodeString } from 'micromark-util-decode-string';

// Pure helpers for the per-page .md endpoint (src/pages/[...slug].md.ts).
// Kept in a separate module so the logic is unit-testable without Astro.

// Discovery header prepended to every per-page .md response AND to
// llms-full.txt (contract shared with the UI agent: do not modify).
export const DISCOVERY_HEADER = `Registry stack documentation: machine-readable Markdown.
Index of all pages: https://docs.registrystack.org/llms.txt
Full corpus: https://docs.registrystack.org/llms-full.txt`;

/**
 * Bind discovery URLs to the public base used by this build.
 *
 * @param publicBase - Astro base path, such as "/" or "/dev/".
 */
export function discoveryHeaderForBase(publicBase: string | undefined = '/'): string {
  return DISCOVERY_HEADER.replaceAll(origin + '/', docsBase(publicBase));
}

/**
 * Map a docs collection entry slug to the output path param used in
 * src/pages/[...slug].md.ts so the generated file URL matches the page URL.
 *
 * The docs collection uses `docsLoader()`, which sets `entry.id` to the
 * path relative to src/content/docs/ without extension:
 *   "index"                                    -> "index"
 *   "explanation/architecture"                 -> "explanation/architecture"
 *   "products/registry-relay/index"            -> "products/registry-relay"
 *   "products/registry-relay/configuration"    -> "products/registry-relay/configuration"
 *
 * Astro trims a trailing "/index" to match the URL; we mirror that here.
 * The caller uses the returned value as the `slug` route param, producing
 * /explanation/architecture.md, /index.md, etc.
 */
export function entrySlugToOutputPath(entryId: string): string {
  // A bare "index" becomes the site root -> maps to "index" (-> /index.md)
  if (entryId === 'index') return 'index';
  // A product (or any) sub-index: strip the trailing /index segment so the
  // output path aligns with the canonical page URL.
  if (entryId.endsWith('/index')) return entryId.slice(0, -'/index'.length);
  return entryId;
}

const origin = 'https://docs.registrystack.org';

function docsBase(base: string | undefined): string {
  const path = (base || '').replace(/^\/+|\/+$/g, '');
  return path ? origin + '/' + path + '/' : origin + '/';
}

/** Give assistants a small set of task links before the bulk downloads. */
export function documentationIndex(base: string | undefined, label: string, hasCasework = true): string {
  const root = docsBase(base);
  const tasks = [
    ['Choose how to adopt Registry Stack', 'start/adopt'],
    ['Install or update the CLI and run a local project', 'configure/run-a-project-with-rstack-dev'],
    ['Test access to a contact from two districts', 'tutorials/first-breg'],
    ['Check an age rule with Registry Evidence', 'tutorials/first-evidence-assertion'],
    ['Run schema and startup tests', 'configure/breg-journeys'],
    ...(hasCasework ? [['Route a request for staff review', 'start/casework']] : []),
    ['Deploy and operate Base Registry Engine', 'operate/breg'],
  ];
  return [
    discoveryHeaderForBase(base),
    'Registry Stack ' + label,
    '## Individual guides',
    tasks.map(([task, path]) => '- [' + task + '](' + root + path + '.md)').join('\n'),
  ].join('\n\n');
}

// The same relative link resolves differently on /tutorials/first-breg/ and
// /tutorials/first-breg.md. Edit just the destinations so source examples,
// code fences, link titles and the rest of the author's formatting survive.
export function readableBody(body: string, page: URL): string {
  const events = postprocess(parse({ extensions: [{ disable: { null: ['htmlFlow'] } }] })
    .document().write(preprocess()(body, 'utf8', true)));
  const edits: { start: number; end: number; text: string }[] = [];
  const code: [number, number][] = [];
  function resolveLink(raw: string, markdown = false): string {
    const link = decodeString(raw);
    if (/^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(link)) return raw;
    const url = new URL(link, page).href;
    // Markdown escapes are removed by decodeString. A literal ')' would
    // end the link early, so encode both delimiters in rewritten URLs.
    return markdown ? url.replaceAll('(', '%28').replaceAll(')', '%29') : url;
  }
  for (const [event, token] of events) {
    if (event !== 'enter') continue;
    const start = token.start.offset;
    const end = token.end.offset;
    switch (token.type) {
      case 'codeText':
      case 'codeIndented':
      case 'codeFenced':
        code.push([start, end]);
        break;
      case 'resourceDestinationString':
      case 'definitionDestinationString':
        edits.push({ start, end, text: resolveLink(body.slice(start, end), true) });
        break;
      case 'htmlText': {
        const tag = body.slice(start, end);
        if (tag.startsWith('<!--')) break;
        const text = tag.replace(/(\s(?:href|src)=)(["'])(.*?)\2/gi,
          (_, attribute, quote, href) => attribute + quote + resolveLink(href) + quote);
        if (text !== tag) edits.push({ start, end, text });
        break;
      }
    }
  }
  // Drop MDX authoring imports and comments, except in verbatim code.
  const authoring = /\{\/\*[\s\S]*?\*\/\}|<!--[\s\S]*?-->|^import [^\r\n]+ from ['"](?:@astrojs\/starlight\/components|(?:\.\.\/)+(?:components|data\/generated|lib)\/[^'"]+)['"];?[ \t]*\r?\n?/gm;
  for (const match of body.matchAll(authoring)) {
    const start = match.index;
    if (code.some(([from, to]) => start >= from && start < to)) continue;
    edits.push({ start, end: start + match[0].length, text: '' });
  }

  // A source comment may itself contain links. Its removal takes precedence.
  let offset = 0;
  let output = '';
  for (const edit of edits.sort((a, b) => a.start - b.start || b.end - a.end)) {
    if (edit.start < offset) continue;
    output += body.slice(offset, edit.start) + edit.text;
    offset = edit.end;
  }
  return output + body.slice(offset);
}

/** Build the copyable version for this docset, after resolving product gates. */
export function buildPageMarkdown(
  title: string,
  description: string | undefined,
  body: string,
  publicBase: string | undefined,
  source: { entryId: string; label: string },
): string {
  const path = entrySlugToOutputPath(source.entryId);
  const page = new URL(path === 'index' ? '' : path + '/', docsBase(publicBase));
  const parts = [
    discoveryHeaderForBase(publicBase), '',
    'Registry Stack ' + source.label + ' · [Read this page in HTML](' + page.href + ')',
    '', '# ' + title,
  ];
  if (description) parts.push('', '> ' + description);
  parts.push('', readableBody(body, page));
  return parts.join('\n');
}

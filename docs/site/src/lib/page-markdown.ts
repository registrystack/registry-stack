// Pure helpers for the per-page .md endpoint (src/pages/[...slug].md.ts).
// Kept in a separate module so the logic is unit-testable without Astro.

// Discovery header prepended to every per-page .md response AND to
// llms-full.txt (contract shared with the UI agent: do not modify).
export const DISCOVERY_HEADER = `Registry stack documentation: machine-readable Markdown.
Index of all pages: https://docs.registrystack.org/llms.txt
Full corpus: https://docs.registrystack.org/llms-full.txt`;

/**
 * Public address of the docset this build serves, with a trailing slash.
 *
 * @param publicBase - Astro base path, such as "/" or "/dev/".
 */
export function publicRoot(publicBase: string | undefined = '/'): string {
  const normalizedBase = `/${String(publicBase)
    .replace(/^\/+|\/+$/g, '')}/`.replace(/^\/\/$/, '/');
  return `https://docs.registrystack.org${normalizedBase}`;
}

/**
 * Bind discovery URLs to the public base used by this build.
 *
 * @param publicBase - Astro base path, such as "/" or "/dev/".
 */
export function discoveryHeaderForBase(publicBase: string | undefined = '/'): string {
  return DISCOVERY_HEADER.replaceAll('https://docs.registrystack.org/', publicRoot(publicBase));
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

// Match code before looking for MDX or the start of a relative Markdown link.
// Leave example links in fenced blocks and inline code exactly as written.
const MARKDOWN_TOKENS =
  /^[ \t>]*(`{3,}|~{3,})[^\n]*\n[\s\S]*?^[ \t>]*\1[`~]*[ \t]*$|(`+)(?!`)[^\n]*?[^`\n]\2(?!`)|\{\/\*[\s\S]*?\*\/\}|^import [^\n]*['"];?[ \t]*$|\]\(((?:\.\.\/)+|\.\/)/gm;

function markdownBody(body: string, entryId: string): string {
  // The HTML page /start/flow/ is one directory deeper than /start/flow.md.
  // Root and standalone .md sources already use their final directory.
  const directory = entryId && entryId !== 'index' ? entrySlugToOutputPath(entryId).split('/').pop() : '';
  return body
    .replace(MARKDOWN_TOKENS, (match, fence, span, prefix) => {
      if (fence || span) return match;
      if (!prefix) return '\0'; // MDX comment or import
      if (!directory) return match;
      if (prefix === './') return `](./${directory}/`;
      return '](' + (prefix.slice('../'.length) || './');
    })
    .replace(/(?:^[ \t]*\0[ \t]*\n(?:[ \t]*\n)*)|\0/gm, '')
    .trim();
}

/**
 * Build the Markdown body for a single docs page.
 *
 * @param title - Page title from frontmatter.
 * @param description - Optional description from frontmatter.
 * @param body - Raw Markdown body (entry.body from the content collection,
 *               which excludes frontmatter).
 * @param entryId - Collection entry for links relative to the corresponding HTML page.
 */
export function buildPageMarkdown(
  title: string,
  description: string | undefined,
  body: string,
  publicBase: string | undefined = '/',
  entryId: string = '',
): string {
  const parts: string[] = [discoveryHeaderForBase(publicBase), '', `# ${title}`];
  if (description) {
    parts.push('', `> ${description}`);
  }
  parts.push('', markdownBody(body, entryId));
  return parts.join('\n');
}

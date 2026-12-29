// Per-page machine-readable Markdown endpoint.
//
// URL scheme (contract shared with the UI agent):
//   Page pathname with trailing slash removed, then ".md"
//   /explanation/architecture/ -> /explanation/architecture.md
//   /                          -> /index.md
//   /products/registry-relay/  -> /products/registry-relay.md
// The parts of a long reference page have an address below it and no HTML page.
//
// Routes ending in a file extension (.md) are exempt from Astro's
// trailingSlash enforcement, so this coexists with `trailingSlash: 'always'`.
import type { GetStaticPathsResult } from 'astro';
import { buildPageMarkdown, entrySlugToOutputPath } from '../lib/page-markdown';
import { publishedPages, type PublishedPage } from '../lib/published-pages';

export const prerender = true;

export async function getStaticPaths(): Promise<GetStaticPathsResult> {
  return (await publishedPages()).map((page) => ({
    params: { slug: entrySlugToOutputPath(page.id) },
    props: { page },
  }));
}

export async function GET({ props }: { props: { page: PublishedPage } }) {
  const { page } = props;
  const body = buildPageMarkdown(
    page.title,
    page.description,
    page.body,
    import.meta.env.BASE_URL,
    page.hasHtml ? page.id : '',
  );
  return new Response(body, {
    headers: { 'content-type': 'text/markdown; charset=utf-8' },
  });
}

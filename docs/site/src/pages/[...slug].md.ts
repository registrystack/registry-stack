// Per-page machine-readable Markdown endpoint.
//
// URL scheme (contract shared with the UI agent):
//   Page pathname with trailing slash removed, then ".md"
//   /explanation/architecture/ -> /explanation/architecture.md
//   /                          -> /index.md
//   /products/registry-relay/  -> /products/registry-relay.md
//
// Routes ending in a file extension (.md) are exempt from Astro's
// trailingSlash enforcement, so this coexists with `trailingSlash: 'always'`.
import { getCollection } from 'astro:content';
import type { GetStaticPathsResult } from 'astro';
import docsetsManifest from '../data/generated/docsets.json';
import { resolveDocsetProductRegions, selectedDocset } from '../lib/docset-products.mjs';
import { buildPageMarkdown, entrySlugToOutputPath } from '../lib/page-markdown';

export const prerender = true;

export async function getStaticPaths(): Promise<GetStaticPathsResult> {
  const entries = await getCollection('docs', ({ data }) => !data.draft);
  return entries.map((entry) => ({
    params: { slug: entrySlugToOutputPath(entry.id) },
    props: { entry },
  }));
}

export async function GET({ props }: { props: { entry: Awaited<ReturnType<typeof getCollection<'docs'>>>[number] } }) {
  const { entry } = props;
  const docset = selectedDocset(docsetsManifest, process.env);
  const body = buildPageMarkdown(
    entry.data.title,
    entry.data.description,
    // Drop the <DocsetProduct> regions the rendered page omits for this docset.
    resolveDocsetProductRegions(entry.body ?? '', docset),
    import.meta.env.BASE_URL,
    { entryId: entry.id, label: docset.label },
  );
  return new Response(body, {
    headers: { 'content-type': 'text/markdown; charset=utf-8' },
  });
}

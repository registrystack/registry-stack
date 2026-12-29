// The Markdown twins and the pages /llms.txt lists. The docs loader
// (src/content.config.ts) already drops the pages of products this docset does
// not publish.
import { getCollection } from 'astro:content';
import docsetsManifest from '../data/generated/docsets.json';
import { resolveDocsetProductRegions, selectedDocset } from './docset-products.mjs';
import { referenceParts, withPartList } from './reference-parts.mjs';

/** The page that is also published in parts. */
const PAGE_IN_PARTS = 'reference/breg-configuration';

export interface PublishedPage {
  id: string;
  title: string;
  description?: string;
  body: string;
  /** False for a part, whose links are relative to the HTML page it is cut from. */
  hasHtml: boolean;
}

export async function publishedPages(): Promise<PublishedPage[]> {
  const docset = selectedDocset(docsetsManifest, process.env);
  const entries = await getCollection('docs', ({ data }) => !data.draft);
  return entries.flatMap(({ id, data: { title, description }, body = '' }) => {
    // Drop the <DocsetProduct> regions the rendered page omits for this docset.
    const page = { id, title, description, body: resolveDocsetProductRegions(body, docset), hasHtml: true };
    if (id !== PAGE_IN_PARTS) return [page];
    const parts = referenceParts(page);
    return [
      { ...page, body: withPartList(page.body, parts) },
      ...parts.map((part) => ({ ...part, hasHtml: false })),
    ];
  });
}

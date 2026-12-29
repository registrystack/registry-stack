// The pages that get a Markdown twin and a line in /llms.txt. The docs loader
// (src/content.config.ts) already drops the pages of products this docset does
// not publish.
import { getCollection } from 'astro:content';

export function publishedPages() {
  return getCollection('docs', ({ data }) => !data.draft);
}

// /llms.txt: the index of all pages of this docset. The starlight-llms-txt
// options in astro.config.mjs hold the summary and the discovery header, and
// withPageIndexRoute (src/lib/llms-index.mjs) puts this file on the route.
import type { APIRoute } from 'astro';
import { starlightLllmsTxtContext as context } from 'virtual:starlight-llms-txt/context';
import config from 'virtual:starlight/user-config';
import docsetsManifest from '../data/generated/docsets.json';
import { selectedDocset } from '../lib/docset-products.mjs';
import { describedVersion, pageIndexSections } from '../lib/llms-index.mjs';
import { publicRoot } from '../lib/page-markdown';
import { publishedPages } from '../lib/published-pages';
import { page as verifyExtract } from '../pages/examples/population-extract/verify.md';

export const prerender = true;

export const GET: APIRoute = async () => {
  const root = publicRoot(import.meta.env.BASE_URL);
  const pages = (await publishedPages()).map(({ id, data }) => ({
    id,
    title: data.title,
    description: data.description,
  }));
  const title = typeof config.title === 'string' ? config.title : config.title.en;
  const index = [
    `# ${title}`,
    `> ${context.description}`,
    describedVersion(selectedDocset(docsetsManifest, process.env)),
    context.details,
    '## Documentation Sets',
    `- [Abridged documentation](${root}llms-small.txt): all pages in one compact file, without the API reference
- [Complete documentation](${root}llms-full.txt): all pages in one file`,
    pageIndexSections([...pages, verifyExtract], root),
  ].join('\n\n');
  return new Response(`${index}\n`, {
    headers: { 'content-type': 'text/plain; charset=utf-8' },
  });
};

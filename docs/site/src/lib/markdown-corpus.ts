import { readdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { AstroIntegration } from 'astro';
import { discoveryHeaderForBase, readableBody } from './page-markdown.ts';

// Starlight renders MDX (including tables and tabs) and abridges the small
// corpus. Retain that rendering. Its documented separator lets us identify
// chapter boundaries without treating an example's heading as a new page.
export const chapterSeparator = '\n\n<!-- registry-stack-chapter -->\n\n';

function heading(text: string) {
  const [title, description] = text.split('\n\n', 2);
  return description?.startsWith('> ') ? title + '\n\n' + description : title;
}

function needsRendering(guide: string) {
  const component = /^<(?:QuickstartMeta|Tabs|BRegClientCapabilities|BRegProposalQueryKeys|ContractsTable|PostureDiagnosticsTable|StandardsTable|StandardsPlainList|IdentitySurfaceTable)\b/m;
  if (!component.test(guide)) return false;
  return component.test(guide.replace(/^(`{3,}|~{3,})[^\n]*\n[\s\S]*?^\1[ \t]*$/gm, ''));
}

export function linkChapters(
  corpus: string, guides: string[], base: string | undefined, label: string,
  rendered?: Map<string, string>,
) {
  const header = discoveryHeaderForBase(base);
  // Both formats take title and description from the collection. Page titles
  // alone can repeat. Never attribute a chapter to a guessed page or version.
  const sources = new Map<string, { page: URL; guide: string } | null>();
  for (const guide of guides) {
    if (!guide.startsWith(header)) continue;
    const [, source, ...content] = guide.split('\n\n', 4);
    const url = source.match(/\[Read this page in HTML\]\((https:\/\/[^)]+)\)$/)?.[1];
    if (!url) continue;
    const key = heading(content.join('\n\n'));
    sources.set(key, sources.has(key) ? null : { page: new URL(url), guide });
  }
  const [, ...chapters] = corpus.split(chapterSeparator);
  if (!chapters.length) throw new Error('No documentation chapters from starlight-llms-txt');
  const output = [header, 'Registry Stack ' + label];
  for (const chapter of chapters) {
    const key = heading(chapter);
    const match = sources.get(key);
    if (!match) throw new Error('Expected one unique source for this chapter. Check title and description.\n' + key);
    // Splitters use the H1 as a boundary. Keep each citation in the chapter
    // it describes, even if a tool retrieves only that one section.
    const { page, guide } = match;
    const source = 'Registry Stack ' + label + ' · [Read this page in HTML](' + page.href + ')';
    const content = readableBody(chapter, page);
    output.push(key + '\n\n' + source + content.slice(key.length));
    // Some pages contain interactive MDX or generated reference components.
    // Reuse Starlight's full rendering for those guides. Keep hand-authored
    // Markdown (including example fences) unchanged everywhere else.
    if (rendered && needsRendering(guide)) {
      rendered.set(guide, [header, source, content].join('\n\n'));
    }
  }
  return output.join('\n\n');
}

export function linkDocumentationCorpora(base: string | undefined, label: string): AstroIntegration {
  return {
    name: 'registry-stack-documentation-links',
    hooks: {
      'astro:build:done': async ({ dir }) => {
        const out = fileURLToPath(dir);
        const files = await readdir(out, { recursive: true, withFileTypes: true });
        const markdown = new Map<string, string>();
        for (const file of files) {
          if (file.isFile() && file.name.endsWith('.md')) {
            const path = join(file.parentPath, file.name);
            markdown.set(await readFile(path, 'utf8'), path);
          }
        }
        const guides = [...markdown.keys()];
        const rendered = new Map<string, string>();
        for (const file of ['llms-full.txt', 'llms-small.txt']) {
          const path = join(out, file);
          const corpus = await readFile(path, 'utf8');
          const linked = linkChapters(corpus, guides, base, label, file === 'llms-full.txt' ? rendered : undefined);
          await writeFile(path, linked);
        }
        for (const [original, content] of rendered) {
          await writeFile(markdown.get(original)!, content);
        }
      },
    },
  };
}

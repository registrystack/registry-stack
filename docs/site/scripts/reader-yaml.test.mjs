import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, relative, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { isMap, isSeq, parseDocument } from 'yaml';

const siteRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const repoRoot = resolve(siteRoot, '../..');

function markdownFiles(directory) {
  const files = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = resolve(directory, entry.name);
    if (entry.isDirectory()) files.push(...markdownFiles(path));
    else if (/\.(?:md|mdx)$/u.test(entry.name)) files.push(path);
  }
  return files;
}

function hasNonEmptyFlowMapping(node) {
  if (!node) return false;
  if (isMap(node)) {
    if (node.flow && node.items.length > 0) return true;
    return node.items.some((pair) => hasNonEmptyFlowMapping(pair.key) || hasNonEmptyFlowMapping(pair.value));
  }
  if (isSeq(node)) return node.items.some(hasNonEmptyFlowMapping);
  return false;
}

const readerFiles = [
  ...markdownFiles(resolve(siteRoot, 'src/content/docs')),
  resolve(repoRoot, 'crates/registry-breg-review/README.md'),
  resolve(repoRoot, 'products/coordinator/examples/product-events/README.md'),
  resolve(repoRoot, 'products/evidence/reference/request-adapter/deployment-projects/CONFIG.md'),
];

test('reader-facing YAML fences use block mappings', () => {
  const failures = [];
  for (const file of readerFiles) {
    const lines = readFileSync(file, 'utf8').split('\n');
    for (let index = 0; index < lines.length; index += 1) {
      const opening = lines[index].match(/^\s*```([^\s{]*)(.*)$/u);
      if (!opening) continue;
      let end = index + 1;
      while (end < lines.length && !/^\s*```\s*$/u.test(lines[end])) end += 1;
      if (end >= lines.length) break;
      const language = opening[1].toLowerCase();
      const location = `${relative(repoRoot, file)}:${index + 1}`;
      if (language === 'json' && /test-excerpt="[^"]+\.ya?ml"/u.test(opening[2])) {
        failures.push(`${location}: a .yaml excerpt is labelled JSON`);
      }
      if (language === 'yaml' || language === 'yml') {
        const document = parseDocument(lines.slice(index + 1, end).join('\n'), { uniqueKeys: true });
        if (document.errors.length === 0 && hasNonEmptyFlowMapping(document.contents)) {
          failures.push(`${location}: YAML contains a non-empty flow mapping`);
        }
      }
      index = end;
    }
  }
  assert.deepEqual(failures, []);
});

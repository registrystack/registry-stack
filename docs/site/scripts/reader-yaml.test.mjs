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

function yamlContainsFlowMapping(source, { fragments = false } = {}) {
  while (source !== '') {
    const document = parseDocument(source, { uniqueKeys: true });
    const error = document.errors[0];
    if (!error) return hasNonEmptyFlowMapping(document.contents);

    // A diff can start inside a collection and show the next outer key.
    // Check both fragments at the line where the first collection ends.
    if (!fragments || error.code !== 'UNEXPECTED_TOKEN') return false;
    const next = source.lastIndexOf('\n', error.pos[0] - 1) + 1;
    if (next === 0) return false;
    if (yamlContainsFlowMapping(source.slice(0, next))) return true;
    source = source.slice(next);
  }
  return false;
}

function diffPostimage(lines, fenceIndent) {
  const after = [];
  for (const rawLine of lines) {
    const indent = Math.min(fenceIndent, rawLine.match(/^\s*/u)[0].length);
    const line = rawLine.slice(indent);
    if (line === '' || /^[ +]/u.test(line)) after.push(line.slice(1));
    else if (!line.startsWith('-')) return undefined;
  }
  return after.join('\n');
}

const readerFiles = [
  ...markdownFiles(resolve(siteRoot, 'src/content/docs')),
  resolve(repoRoot, 'crates/registry-breg-review/README.md'),
  resolve(repoRoot, 'products/coordinator/examples/product-events/README.md'),
  resolve(repoRoot, 'products/evidence/reference/request-adapter/deployment-projects/CONFIG.md'),
];

test('YAML diff fences check added and context mappings', () => {
  const markdown = [
    '```diff lang="yaml" title="registry.yaml" test-edit',
    ' fields:',
    '+  - {id: name}',
    '```',
    '',
    '  ```diff title="registry.yaml" lang="yaml"',
    '         - {id: name}',
    '  +      - id: email',
    '       constraints:',
    '  ```',
    '',
    '```diff lang="yaml"',
    '    - age-checker-service',
    '    grants:',
    '+   - {definition: adult-status}',
    '```',
  ].join('\n');

  assert.deepEqual(yamlFenceFailures(markdown), [
    '1: YAML contains a non-empty flow mapping',
    '6: YAML contains a non-empty flow mapping',
    '12: YAML contains a non-empty flow mapping',
  ]);
});

test('YAML diff fences allow removed flow mappings and block-style fragments', () => {
  const markdown = [
    '```diff lang="yaml"',
    '      - id: code',
    '-     - {id: name}',
    '+     - id: name',
    '+       tags: [one, two]',
    '+       attributes: {}',
    '+       note: |',
    '+         Literal {key: value}',
    '    constraints:',
    '```',
    '',
    '```diff title="example.yaml"',
    '+fields: {id: name}',
    '```',
  ].join('\n');

  assert.deepEqual(yamlFenceFailures(markdown), []);
});

function yamlFenceFailures(markdown) {
  const failures = [];
  const lines = markdown.split(/\r?\n/u);
  for (let index = 0; index < lines.length; index += 1) {
    const opening = lines[index].match(/^(\s*)```([^\s{]*)(.*)$/u);
    if (!opening) continue;
    let end = index + 1;
    while (end < lines.length && !/^\s*```\s*$/u.test(lines[end])) end += 1;
    if (end >= lines.length) break;
    const [, indent, fenceLanguage, meta] = opening;
    const language = fenceLanguage.toLowerCase();
    const lineNumber = index + 1;
    if (language === 'json' && /test-excerpt="[^"]+\.ya?ml"/u.test(meta)) {
      failures.push(`${lineNumber}: a .yaml excerpt is labelled JSON`);
    }
    const yamlDiff = language === 'diff' && /(?:^|\s)lang="ya?ml"(?=\s|$)/iu.test(meta);
    if (language === 'yaml' || language === 'yml' || yamlDiff) {
      const body = lines.slice(index + 1, end);
      const source = yamlDiff ? diffPostimage(body, indent.length) : body.join('\n');
      if (source !== undefined && yamlContainsFlowMapping(source, { fragments: yamlDiff })) {
        failures.push(`${lineNumber}: YAML contains a non-empty flow mapping`);
      }
    }
    index = end;
  }
  return failures;
}

test('reader-facing YAML fences use block mappings', () => {
  const failures = readerFiles.flatMap((file) =>
    yamlFenceFailures(readFileSync(file, 'utf8')).map((failure) => `${relative(repoRoot, file)}:${failure}`),
  );
  assert.deepEqual(failures, []);
});

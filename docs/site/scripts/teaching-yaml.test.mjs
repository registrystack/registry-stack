import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { isCollection, parseAllDocuments, visit } from 'yaml';
import { starterFiles } from './generate-breg-evidence-starter.mjs';
import { exampleFiles, sourceRecipeFiles } from './generate-evidence-examples.mjs';

const archives = [
  ['BReg and Evidence starter', 'breg/evidence', starterFiles],
  ['Evidence examples', 'evidence/examples', exampleFiles],
  ['Evidence source recipes', 'evidence/source-recipes', sourceRecipeFiles],
];

for (const [label, directory, files] of archives) {
  test(`${label} archive teaches block YAML`, async () => {
    const issues = [];
    const root = new URL(`../../../products/${directory}/`, import.meta.url);
    for (const path of files.filter((name) => /\.yaml(?:\.fragment)?$/u.test(name))) {
      const source = await readFile(new URL(path, root), 'utf8');
      for (const document of parseAllDocuments(source)) {
        assert.deepEqual(document.errors, [], path);
        visit(document, {
          Map(_key, map) {
            if (map.flow && map.items.length) issues.push(`${path} contains a flow mapping`);
          },
          Seq(_key, sequence) {
            if (sequence.flow && sequence.items.some(isCollection)) {
              issues.push(`${path} contains a flow sequence of collections`);
            }
          },
        });
      }
    }
    assert.deepEqual([...new Set(issues)], []);
  });
}

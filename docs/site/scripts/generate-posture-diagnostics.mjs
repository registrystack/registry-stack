import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

import { publishJson } from './configuration-reference.mjs';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const output = 'docs/site/src/data/posture-diagnostics.json';
// Each declaration type and the fields its struct literal must give.
const declarations = {
  DevelopmentSetting: ['code', 'key', 'summary', 'production'],
  ExplicitProductionSetting: ['code', 'key', 'summary'],
};
const identifier = /^[A-Za-z_]\w*$/u;

// Keep literal strings intact and ignore comments so neither can introduce
// declaration tokens. A Rust block comment can itself contain block comments.
function rustTokens(source) {
  const token = /\/\/[^\n]*|\/\*|r(#+)?"[\s\S]*?"\1|"(?:\\[\s\S]|[^"\\])*"|'(?:\\.|[^'\\\n])'|::|\w+|[^\s]/gu;
  const comment = /\/\*|\*\//gu;
  const tokens = [];
  for (let match; (match = token.exec(source));) {
    if (match[0] === '/*') {
      comment.lastIndex = token.lastIndex;
      let depth = 1;
      while (depth) {
        const boundary = comment.exec(source);
        if (!boundary) throw new Error('unterminated Rust block comment');
        depth += boundary[0] === '/*' ? 1 : -1;
      }
      token.lastIndex = comment.lastIndex;
    } else if (!match[0].startsWith('//')) {
      tokens.push(match[0]);
    }
  }
  return tokens;
}

function skipTestItem(tokens, start) {
  // Skip the following item, including other attributes and an optional body.
  const closing = { '(': ')', '[': ']', '{': '}' };
  const stack = [];
  for (let index = start; index < tokens.length; index++) {
    const token = tokens[index];
    if (Object.hasOwn(closing, token)) {
      stack.push(closing[token]);
    } else if (token === stack.at(-1)) {
      stack.pop();
      if (token === '}' && stack.length === 0) return index;
    } else if (token === ';' && stack.length === 0) {
      return index;
    }
  }
  return tokens.length;
}

// The declaration type named at `index`, after any path qualifier.
function settingType(tokens, index) {
  while (tokens[index + 1] === '::' && identifier.test(tokens[index] ?? '')) {
    index += 2;
  }
  return Object.hasOwn(declarations, tokens[index]) ? { type: tokens[index], end: index + 1 } : null;
}

function readSetting(tokens, start, file, name, type) {
  const fail = (message) => {
    throw new Error(file + ' (' + name + '): ' + message);
  };
  const fields = declarations[type];
  const literal = settingType(tokens, start);
  const open = literal?.type === type ? literal.end : -1;
  if (tokens[open] !== '{') fail('expected a ' + type + ' struct literal');

  const values = {};
  let index = open + 1;
  while (tokens[index] !== '}') {
    const field = tokens[index];
    if (!fields.includes(field) || Object.hasOwn(values, field) || tokens[index + 1] !== ':') {
      fail('expected each field ' + fields.join(', ') + ' once');
    }
    const literal = tokens[index + 2];
    if (!literal?.startsWith('"')) fail(field + ' must use a string literal');
    try {
      values[field] = JSON.parse(literal);
    } catch {
      fail(field + ' must use a string literal with JSON-compatible escapes');
    }
    if (!values[field].trim()) fail(field + ' must be nonempty');
    index += 3;
    if (tokens[index] === ',') index++;
    else if (tokens[index] !== '}') fail(field + ' must use a single string literal');
  }
  if (fields.some((field) => !Object.hasOwn(values, field))) fail('missing required field');
  // The runtime appends to the summary, so a final period breaks its message.
  if (values.summary.endsWith('.')) fail('summary is a message fragment and must not end with a period');
  const crate = file.split('/')[1];
  return type === 'DevelopmentSetting'
    ? { code: values.code, key: values.key, condition: values.summary, remedy: values.production, crate }
    : { code: values.code, key: values.key, condition: values.summary, crate };
}

function readDeclarations(source, file) {
  const tokens = rustTokens(source);
  const rows = { DevelopmentSetting: [], ExplicitProductionSetting: [] };
  for (let index = 0; index < tokens.length; index++) {
    if (tokens.slice(index, index + 7).join('') === '#[cfg(test)]') {
      index = skipTestItem(tokens, index + 7);
      continue;
    }
    if (tokens[index] !== 'static' && tokens[index] !== 'const') continue;
    const name = tokens[index + 1];
    if (!identifier.test(name ?? '') || tokens[index + 2] !== ':') continue;
    const declared = settingType(tokens, index + 3);
    if (!declared || tokens[declared.end] !== '=') continue;
    rows[declared.type].push(readSetting(tokens, declared.end + 1, file, name, declared.type));
  }
  return rows;
}

async function* rustFiles(directory, base) {
  for (const entry of await readdir(join(directory, base), { withFileTypes: true })) {
    const path = base + '/' + entry.name;
    if (entry.isDirectory() && entry.name !== 'tests') yield* rustFiles(directory, path);
    if (entry.isFile() && entry.name.endsWith('.rs') && !entry.name.endsWith('_tests.rs')) {
      yield path;
    }
  }
}

export async function generatePostureDiagnostics(directory) {
  const byKey = { DevelopmentSetting: new Map(), ExplicitProductionSetting: new Map() };
  const sources = [];
  const crates = await readdir(join(directory, 'crates'), { withFileTypes: true });
  for (const crate of crates.filter((entry) => entry.isDirectory())) {
    const cratePath = 'crates/' + crate.name;
    const entries = await readdir(join(directory, cratePath), { withFileTypes: true });
    if (!entries.some((entry) => entry.name === 'src' && entry.isDirectory())) continue;
    for await (const file of rustFiles(directory, cratePath + '/src')) {
      const source = await readFile(join(directory, file), 'utf8');
      if (!Object.keys(declarations).some((type) => source.includes(type))) continue;
      const found = readDeclarations(source, file);
      if (Object.values(found).some((rows) => rows.length)) sources.push(file);
      for (const [type, rows] of Object.entries(found)) {
        for (const row of rows) {
          // Every declaration of a code and key carries the same metadata;
          // the row lists each crate that declares it.
          const { crate, ...metadata } = row;
          const id = JSON.stringify([row.code, row.key]);
          const previous = byKey[type].get(id);
          if (previous && JSON.stringify(previous.metadata) !== JSON.stringify(metadata)) {
            throw new Error(file + ' and ' + previous.file + ': conflicting metadata for ' + row.code + ' (' + row.key + ')');
          }
          const crates = new Set(previous?.crates).add(crate);
          byKey[type].set(id, { file: previous?.file ?? file, metadata, crates });
        }
      }
    }
  }
  if (!byKey.DevelopmentSetting.size) throw new Error('no DevelopmentSetting declarations found');
  const sorted = (rows) => [...rows.keys()].sort().map((id) => {
    const { metadata, crates } = rows.get(id);
    return { ...metadata, crates: [...crates].sort() };
  });
  return {
    sources: sources.sort(),
    diagnostics: sorted(byKey.DevelopmentSetting),
    explicit: sorted(byKey.ExplicitProductionSetting),
  };
}

async function main() {
  const { values } = parseArgs({
    options: { check: { type: 'boolean' }, write: { type: 'boolean' }, root: { type: 'string' } },
  });
  if (Boolean(values.check) === Boolean(values.write)) {
    throw new Error('pass either --check or --write');
  }
  const directory = values.root ?? root;
  const data = await generatePostureDiagnostics(directory);
  const path = join(directory, output);
  if (values.write) {
    await publishJson(path, data);
  } else {
    const text = await readFile(path, 'utf8');
    if (text !== JSON.stringify(data, null, 2) + '\n') {
      throw new Error(output + ' is out of date. Run npm run generate:posture-diagnostics in docs/site.');
    }
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  try {
    await main();
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}

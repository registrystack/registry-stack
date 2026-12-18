import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import YAML from 'yaml';

import { publishJson } from './configuration-reference.mjs';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const output = 'docs/site/src/data/identity-surface.json';
const meanings = 'docs/site/src/data/identity-surface.yaml';
const register = 'docs/site/src/data/standards.yaml';

// The Rust sources that name the identity surface, and the items each one is
// scanned for. `constants` selects `const` items by name; `functions` names
// functions whose string literals form a list; `defaults` names types whose
// `impl Default` body holds the default claim names.
export const scans = [
  { source: 'crates/registry-session/src/wire.rs', constants: /_HEADER$/u },
  { source: 'crates/registry-platform-oidc/src/call_context.rs', constants: /_HEADER$/u },
  { source: 'crates/registry-platform-oidc/src/call_context/verification.rs', constants: /(_HEADER|_TOKEN_TYPE)$/u },
  { source: 'crates/registry-platform-httputil/src/client/private_key_jwt.rs', constants: /(^|_)(GRANT_TYPE|TOKEN_TYPE|ASSERTION_TYPE)$/u },
  { source: 'crates/registry-platform-authcommon/src/client_assertion.rs', constants: /_TYP$/u },
  {
    source: 'crates/registry-platform-oidc/src/authorization_claims.rs',
    constants: /_CLAIM$/u,
    defaults: ['ClaimNames'],
  },
  { source: 'crates/registry-platform-oidc/src/issuer_set.rs', constants: /_CLAIM$/u },
  { source: 'crates/registry-platform-oidc/src/lib.rs', functions: ['reserved_scope_claim_requires_mapping'] },
  { source: 'crates/registry-platform-config/src/claims.rs', constants: /^(PROTOCOL_CLAIMS|ISSUER_OWNED_CLAIMS|ISSUER_OWNED_CLAIM_PREFIX)$/u },
  { source: 'crates/registry-platform-config/src/identity_facts.rs', constants: /(_CLAIM|^ISSUER_PROFILE_CLAIMS)$/u },
  { source: 'crates/registry-platform-config/src/caller_issuers.rs', constants: /^(RESERVED_SCOPE_CLAIMS|DEFAULT_SCOPE_CLAIM)$/u },
  { source: 'crates/registry-rstack-dev/src/plan.rs', functions: ['reserved_claim'] },
  { source: 'crates/registry-evidence/src/config.rs', constants: /^RESERVED(_CLAIMS)?$/u },
  { source: 'crates/registry-breg/src/auth.rs', constants: /^NON_SCOPE_CLAIMS$/u },
  { source: 'crates/registry-breg/src/consent.rs', constants: /^(RECIPIENTS_CLAIM|DECISIONS_CLAIM_PREFIX)$/u },
  { source: 'crates/registry-breg/src/api/mod.rs', constants: /^REVIEW_COMPLETION_RECIPIENT_HEADER$/u },
  { source: 'crates/registry-casework/src/http.rs', constants: /^DELEGATED_READER_HEADER$/u },
];

// Sections a meaning row may belong to, and the fields each row must give.
export const sections = {
  headers: ['meaning', 'set_by', 'read_by', 'stripped'],
  'token-types': ['meaning', 'standard'],
  grants: ['meaning', 'standard'],
  'claim-names': ['meaning'],
  'reserved-lists': ['purpose', 'applies_to'],
};
const claimFields = ['name', 'standard', 'readers', 'purpose', 'authority'];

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

function skipItem(tokens, start) {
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

function stringValue(token, where) {
  if (token.startsWith('r')) return token.replace(/^r(#*)"([\s\S]*)"\1$/u, '$2');
  try {
    return JSON.parse(token);
  } catch {
    throw new Error(where + ': string literal must use JSON-compatible escapes');
  }
}

const isString = (token) => /^r?#*"/u.test(token ?? '');

// The index of the bracket that closes the one at `open`.
function closingBracket(tokens, open) {
  const pairs = { '(': ')', '[': ']', '{': '}' };
  const stack = [];
  for (let index = open; index < tokens.length; index++) {
    if (Object.hasOwn(pairs, tokens[index])) stack.push(pairs[tokens[index]]);
    else if (tokens[index] === stack.at(-1)) {
      stack.pop();
      if (!stack.length) return index;
    }
  }
  throw new Error('unbalanced brackets');
}

// The string literals between the bracket at `open` and its match.
function literalsWithin(tokens, open, where) {
  if (!'([{'.includes(tokens[open] ?? '-')) throw new Error(where + ': expected a body');
  return tokens.slice(open + 1, closingBracket(tokens, open)).filter(isString).map((token) => stringValue(token, where));
}

function readConstant(tokens, index, where) {
  // `const NAME: TYPE = VALUE;` with a single string or a literal array.
  let at = index + 3;
  while (at < tokens.length && tokens[at] !== '=' && tokens[at] !== ';') {
    at = '([{'.includes(tokens[at]) ? closingBracket(tokens, at) + 1 : at + 1;
  }
  if (tokens[at] !== '=') throw new Error(where + ': expected a value');
  let value = at + 1;
  if (tokens[value] === '&') value++;
  if (isString(tokens[value]) && tokens[value + 1] === ';') return stringValue(tokens[value], where);
  if (tokens[value] === '[') {
    const end = closingBracket(tokens, value);
    if (tokens[end + 1] !== ';') throw new Error(where + ': a scanned list must be a literal array');
    const inside = tokens.slice(value + 1, end).filter((token) => token !== ',');
    if (!inside.length || !inside.every(isString)) {
      throw new Error(where + ': a scanned list must hold only string literals');
    }
    return inside.map((token) => stringValue(token, where));
  }
  throw new Error(where + ': a scanned constant must be a string literal or a list of them');
}

export function scanSource(text, scan) {
  const tokens = rustTokens(text);
  const found = [];
  const wanted = new Set([...(scan.functions ?? []), ...(scan.defaults ?? [])]);
  for (let index = 0; index < tokens.length; index++) {
    if (tokens.slice(index, index + 7).join('') === '#[cfg(test)]') {
      index = skipItem(tokens, index + 7);
      continue;
    }
    const name = tokens[index + 1];
    const where = scan.source + ' (' + name + ')';
    if (tokens[index] === 'const' && scan.constants?.test(name ?? '') && tokens[index + 2] === ':') {
      found.push({ constant: name, value: readConstant(tokens, index, where) });
    } else if (tokens[index] === 'fn' && scan.functions?.includes(name)) {
      let open = index + 2;
      while (open < tokens.length && tokens[open] !== '{') open++;
      found.push({ constant: name, value: literalsWithin(tokens, open, where) });
      wanted.delete(name);
    } else if (tokens.slice(index, index + 3).join(' ') === 'impl Default for' && scan.defaults?.includes(tokens[index + 3])) {
      const type = tokens[index + 3];
      found.push({ constant: type + '::default', value: literalsWithin(tokens, index + 4, scan.source + ' (' + type + ')') });
      wanted.delete(type);
    }
  }
  if (wanted.size) throw new Error(scan.source + ': did not find ' + [...wanted].join(', '));
  return found.map((item) => ({ source: scan.source, ...item }));
}

function checkRow(row, fields, label) {
  for (const field of fields) {
    const value = row[field];
    if (value === undefined || value === null || value === '' || (Array.isArray(value) && !value.length)) {
      throw new Error(meanings + ': ' + label + ' is missing ' + field);
    }
  }
}

export function joinSurface(scanned, data, standards) {
  const key = (row) => row.source + '#' + row.constant;
  const rows = new Map();
  for (const row of data.constants ?? []) {
    const label = key(row);
    if (!Object.hasOwn(sections, row.section)) throw new Error(meanings + ': ' + label + ' has an unknown section ' + row.section);
    checkRow(row, sections[row.section], label);
    if (rows.has(label)) throw new Error(meanings + ': ' + label + ' is listed twice');
    rows.set(label, row);
  }
  const problems = [];
  const found = new Set();
  const constants = [];
  for (const item of scanned) {
    const label = key(item);
    found.add(label);
    const row = rows.get(label);
    if (!row) {
      problems.push(label + ' is scanned but has no row in ' + meanings);
      continue;
    }
    constants.push({ ...row, value: item.value });
  }
  for (const label of rows.keys()) {
    if (!found.has(label)) problems.push(label + ' has a row in ' + meanings + ' but the scan no longer finds it');
  }

  const claims = data.claims ?? [];
  const names = new Set();
  for (const claim of claims) {
    checkRow(claim, claimFields, 'claim ' + (claim.name ?? '?'));
    if (names.has(claim.name)) throw new Error(meanings + ': claim ' + claim.name + ' is listed twice');
    names.add(claim.name);
  }
  // Every claim name the products define as a constant or default has a row
  // in the claims table, so a new claim cannot appear without a meaning.
  for (const item of constants.filter((row) => row.section === 'claim-names')) {
    for (const value of [item.value].flat()) {
      if (!names.has(value)) problems.push('claim ' + value + ' (' + key(item) + ') has no row under claims in ' + meanings);
    }
  }
  // A standard is a row of the standards register, or `registry` for a name
  // the Registry Stack defines itself.
  for (const row of [...constants, ...claims]) {
    if (row.standard && row.standard !== 'registry' && !standards.has(row.standard)) {
      problems.push((row.name ?? key(row)) + ' names standard ' + row.standard + ', which is not in ' + register);
    }
  }
  if (problems.length) throw new Error(problems.join('\n'));
  const order = Object.keys(sections);
  constants.sort((a, b) => order.indexOf(a.section) - order.indexOf(b.section)
    || [a.value].flat()[0].localeCompare([b.value].flat()[0])
    || key(a).localeCompare(key(b)));
  return { sources: [...new Set(scanned.map((item) => item.source))].sort(), constants, claims };
}

export async function generateIdentitySurface(directory) {
  const scanned = [];
  for (const scan of scans) {
    const text = await readFile(join(directory, scan.source), 'utf8');
    const found = scanSource(text, scan);
    if (!found.length) throw new Error(scan.source + ': the scan found no identity names');
    scanned.push(...found);
  }
  const data = YAML.parse(await readFile(join(directory, meanings), 'utf8'));
  const standards = YAML.parse(await readFile(join(directory, register), 'utf8'));
  return joinSurface(scanned, data, new Set(standards.map((row) => row.id)));
}

async function main() {
  const { values } = parseArgs({
    options: { check: { type: 'boolean' }, write: { type: 'boolean' }, root: { type: 'string' } },
  });
  if (Boolean(values.check) === Boolean(values.write)) {
    throw new Error('pass either --check or --write');
  }
  const directory = values.root ?? root;
  const data = await generateIdentitySurface(directory);
  const path = join(directory, output);
  if (values.write) {
    await publishJson(path, data);
  } else {
    const text = await readFile(path, 'utf8');
    if (text !== JSON.stringify(data, null, 2) + '\n') {
      throw new Error(output + ' is out of date. Run npm run generate:identity-surface in docs/site.');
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

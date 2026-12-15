#!/usr/bin/env node

// Report-only: prints plain-English measures for each page under
// src/content/docs, so writers can see where sentences run long. Never a gate;
// exits 0 whenever the pages can be read.
//
// Measure prose volume and sentence structure separately from shell examples.
// Frontmatter, imports, MDX comments, JSX and HTML tags, fenced code and
// inline code are excluded from prose.
//
// Usage: node scripts/report-readability.mjs [--docs <dir>]

import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const scriptPath = fileURLToPath(import.meta.url);
const scriptDir = dirname(scriptPath);

export const MAX_SENTENCE_WORDS = 25;

function markdownFiles(dir, root = dir) {
  const found = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    // The CLI generator builds a temporary tree beside the published catalog.
    if (dir === root && entry.name === 'products') continue;
    if (dir === join(root, 'reference') &&
        (entry.name === 'cli' || entry.name.startsWith('.cli-reference-'))) continue;
    if (entry.isDirectory()) found.push(...markdownFiles(path, root));
    else if (/\.(md|mdx)$/.test(entry.name)) found.push(path);
  }
  return found.sort();
}

const FENCE = /^[ \t]*(```|~~~)([^\n]*)\n([\s\S]*?)^[ \t]*\1[ \t]*$/gm;

// Removing markup can expose another delimiter. Each match shortens the text.
function stripUntilStable(text, strip) {
  let previous;
  do {
    previous = text;
    text = strip(text);
  } while (text !== previous);
  return text;
}

function pageBody(source) {
  let body = source.replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n/, '');
  let previous;
  do {
    previous = body;
    body = body
      .replace(/\{\/\*[\s\S]*?\*\/\}/g, '')
      .replace(/<!--[\s\S]*?-->/g, '');
  } while (body !== previous);
  return body;
}

// Count printed examples, including skipped blocks. These are source markers,
// not counts of commands, running services or terminals.
function shellMeasures(source) {
  const counts = { shellLines: 0, installerLines: 0, jqAwkLines: 0, placeholders: 0, backgrounds: 0 };
  for (const [, , info, body] of pageBody(source).matchAll(FENCE)) {
    if (!/^\s*(?:sh|bash|shell)(?:\s|$)/.test(info)) continue;
    const lines = body.split('\n').filter((line) => !/^\s*(?:#|$)/.test(line));
    counts.shellLines += lines.length;
    if (lines.some((line) => /\binstall\.sh\b|\brstack install\b/.test(line))) {
      counts.installerLines += lines.length;
    }
    if (/\btest-background=/.test(info)) counts.backgrounds += 1;
    for (const line of lines) {
      if (/\b(?:jq|awk)\b/.test(line)) counts.jqAwkLines += 1;
      counts.placeholders += (line.match(/<[\w.-]+>/g) ?? []).length;
    }
  }
  return counts;
}

// The prose blocks of a page: one string per paragraph, list item, heading-free
// table cell row or HTML text run, with everything that is not prose removed.
export function proseBlocks(source) {
  const prose = pageBody(source)
    .replace(FENCE, '')
    .replace(/^(?:import|export)\s.*$/gm, '')
    .replace(/`[^`\n]*`/g, '');
  const text = stripUntilStable(prose, (body) => body.replace(/<\/?[A-Za-z][^<>]*>/g, ' '))
    .replace(/!?\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/\[([^\]]*)\]\[[^\]]*\]/g, '$1')
    .replace(/<(https?:[^>\s]+)>/g, '')
    .replace(/https?:\/\/\S+/g, '');
  const blocks = [];
  let current = [];
  const flush = () => {
    if (current.length > 0) blocks.push(current.join(' ').replace(/\s+/g, ' ').trim());
    current = [];
  };
  for (const line of text.split('\n')) {
    const trimmed = line.trim();
    if (trimmed === '' || /^#{1,6}\s/.test(trimmed) || /^\|?\s*:?-{2,}/.test(trimmed)) {
      flush();
    } else if (trimmed.startsWith('|')) {
      flush();
      for (const cell of trimmed.split('|')) if (cell.trim() !== '') blocks.push(cell.trim());
    } else if (/^(?:[-*+]|\d+[.)])\s/.test(trimmed)) {
      flush();
      current.push(trimmed.replace(/^(?:[-*+]|\d+[.)])\s+/, ''));
    } else {
      current.push(trimmed.replace(/^>\s?/, ''));
    }
  }
  flush();
  return blocks.map((block) => block.replace(/[*_]{1,3}/g, '')).filter(Boolean);
}

const ABBREVIATIONS = /\b(?:e\.g|i\.e|etc|vs|cf|no)\.$/i;

// Splits a prose block at a full stop, question mark or exclamation mark that
// is followed by a space and a capital letter, or ends the block. A semicolon
// does not end a sentence.
export function sentences(block) {
  const found = [];
  let start = 0;
  for (const match of block.matchAll(/[.!?]+(?=\s+[A-Z"'(\[]|\s*$)/g)) {
    const end = match.index + match[0].length;
    const candidate = block.slice(start, end);
    if (ABBREVIATIONS.test(candidate)) continue;
    found.push(candidate.trim());
    start = end;
  }
  const rest = block.slice(start).trim();
  if (rest !== '') found.push(rest);
  return found.filter((sentence) => /[\p{L}\p{N}]/u.test(sentence));
}

export function wordCount(sentence) {
  return (sentence.match(/[\p{L}\p{N}][\p{L}\p{N}'’_-]*/gu) ?? []).length;
}

export function measure(source, { maxWords = MAX_SENTENCE_WORDS } = {}) {
  const all = proseBlocks(source).flatMap(sentences);
  let words = 0;
  let long = 0;
  let semicolons = 0;
  let commas = 0;
  for (const sentence of all) {
    const count = wordCount(sentence);
    words += count;
    if (count > maxWords) long += 1;
    semicolons += (sentence.match(/;/g) ?? []).length;
    commas += (sentence.match(/,/g) ?? []).length;
  }
  return { words, sentences: all.length, long, semicolons, commas };
}

const perSentence = ({ sentences: count, commas }) => (count === 0 ? 0 : commas / count);

export function reportReadability({ docsDir = resolve(scriptDir, '../src/content/docs') } = {}) {
  const total = { ...measure(''), ...shellMeasures('') };
  const pages = markdownFiles(docsDir).map((file) => {
    const source = readFileSync(file, 'utf8');
    const counts = { ...measure(source), ...shellMeasures(source) };
    for (const key of Object.keys(total)) total[key] += counts[key];
    return { page: relative(docsDir, file), ...counts };
  });
  return { pages, total };
}

export function formatReport({ pages, total }) {
  const row = (name, m) => [
    String(m.sentences).padStart(9), String(m.long).padStart(5), String(m.semicolons).padStart(5),
    perSentence(m).toFixed(2).padStart(9), String(m.words).padStart(7), String(m.shellLines).padStart(6),
    String(m.installerLines).padStart(7), String(m.jqAwkLines).padStart(6),
    String(m.placeholders).padStart(7), String(m.backgrounds).padStart(3), '', name,
  ].join(' ');
  const lines = [
    'Authored pages only. Shell counts nonblank lines except full-line comments.',
    'Install includes shell lines in blocks with install.sh or rstack install.',
    'jq/awk counts matching lines. <value> counts shell placeholders.',
    'bg counts test-background blocks. Check actual terminal needs by hand.',
    `sentences  >${MAX_SENTENCE_WORDS}w semis  commas/s   words  shell install jq/awk <value>  bg  page`,
  ];
  for (const page of pages) lines.push(row(page.page, page));
  lines.push('', row(`TOTAL (${pages.length} pages)`, total));
  return lines.join('\n');
}

if (process.argv[1] && resolve(process.argv[1]) === scriptPath) {
  const docsFlag = process.argv.indexOf('--docs');
  const docsDir = docsFlag === -1 ? undefined : resolve(process.argv[docsFlag + 1]);
  console.log(formatReport(reportReadability(docsDir ? { docsDir } : {})));
}

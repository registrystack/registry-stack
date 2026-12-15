// Read a tutorial page into the journey its annotated code fences describe.
//
// The page is the specification. Every `sh` fence is a step the reader runs,
// in document order, unless its meta string carries test-skip="<reason>". An
// output block whose meta string carries test-expect is checked against the
// output of the nearest sh fence above it: a `json` block by structure, any
// other language as text. Annotations sit in the fence meta string, which
// Expressive Code ignores, so they never reach the rendered page.
//
// test-exit="<status>" on an sh fence says the command is meant to end with
// that status, as a refusal the page demonstrates. A `diff` block titled with
// a file path and marked test-edit is the change the page asks the reader to
// make in that file (see edit.mjs).
//
// A block marked test-excerpt shows part of something larger (see
// excerpt.mjs): with a path, as test-excerpt="<path>", part of that file as it
// stands at that point of the journey; bare, part of the output of the
// nearest sh fence above it. A text excerpt marked test-capture copies one
// <placeholder> per line for use as a quoted argument, "@<path>", or
// NAME="<value>" assignment in later sh fences of this journey. Its lines must
// each appear exactly once, in order, with unrelated lines allowed between.
//
// Output the reader compares against what they see, such as a compiler's
// report, is shown whole with test-expect, not trimmed to an excerpt: when a
// product rewords that output, the change that rewords it updates the page.
// An excerpt is for output the page deliberately shows only part of.
//
// A block titled with a file path and marked test-file is the whole file the
// page asks the reader to create or replace in their editor; marked
// test-append, it is what the page asks the reader to add to the end of it.
//
// test-background="<url>" on an sh fence is a command the page leaves running
// while the reader carries on in another terminal: the journey goes on once
// the URL answers with 2xx. A protected service can require an unauthenticated
// probe to receive 401 with test-background-status="401".
// test-cwd="<dir>" on an sh fence names the directory, inside
// the reader directory, that the page tells the reader to return to first.
//
// test-retry="<seconds>" on an sh fence is for output that arrives after the
// command returns, such as a delivery the registry makes from its own queue:
// the fence runs again, once a second for at most that many seconds, until
// the test-expect or test-excerpt blocks below it match. The page must already
// tell the reader to run the command again when the output is not there yet.
//
// The page is parsed as Markdown rather than MDX, as check-draft-links.mjs
// does: fences, including fences indented inside list items, parse the same
// way, and JSX or comment lines read as paragraphs the journey never runs.

import remarkGfm from 'remark-gfm';
import remarkParse from 'remark-parse';
import { unified } from 'unified';

const parser = unified().use(remarkParse).use(remarkGfm);
const ANNOTATIONS = new Set([
  'test-skip',
  'test-expect',
  'test-exit',
  'test-edit',
  'test-excerpt',
  'test-capture',
  'test-file',
  'test-append',
  'test-background',
  'test-background-status',
  'test-cwd',
  'test-retry',
]);

// Parse the test- tokens of a fence meta string: bare flags and key="value"
// pairs. Other tokens belong to Expressive Code and are ignored here.
export function parseAnnotations(meta) {
  const annotations = {};
  for (const [, key, value] of (meta ?? '').matchAll(/(\S+?)(?:="([^"]*)")?(?=\s|$)/gu)) {
    if (key.startsWith('test-')) annotations[key] = value ?? true;
  }
  return annotations;
}

// The Expressive Code title="..." of a fence meta string, if any.
function titleOf(meta) {
  return (meta ?? '').match(/(?:^|\s)title="([^"]*)"/u)?.[1];
}

// Split a diff block into the lines it expects and the lines it leaves, or
// return undefined when a line is not a -, +, or context line. Trailing blank
// lines are layout, not part of the edit.
function diffSides(code) {
  const lines = code.split('\n');
  while (lines.length > 0 && lines.at(-1).trim() === '') lines.pop();
  const before = [];
  const after = [];
  for (const line of lines) {
    const [marker, rest] = [line.slice(0, 1), line.slice(1)];
    if (marker === '-') before.push(rest);
    else if (marker === '+') after.push(rest);
    else if (marker === ' ' || line === '') {
      before.push(rest);
      after.push(rest);
    } else return undefined;
  }
  return { before, after };
}

// Blank out YAML frontmatter, keeping its lines so reported line numbers stay
// the page's own. Markdown would otherwise read `key: value` above the closing
// `---` as a heading.
function withoutFrontmatter(text) {
  const match = text.match(/^---\n[\s\S]*?\n---\n/u);
  return match ? match[0].replace(/[^\n]/gu, '') + text.slice(match[0].length) : text;
}

function plainText(node) {
  if (node.value !== undefined) return node.value;
  return (node.children ?? []).map(plainText).join('');
}

function* walk(node) {
  yield node;
  for (const child of node.children ?? []) yield* walk(child);
}

// Return { steps, errors }. A step is one of
//   { kind: 'run', line, heading, code, exit?, background?, backgroundStatus?, cwd?, retry? }
//   { kind: 'skip', line, heading, code, reason }
//   { kind: 'expect', line, heading, format, text, runIndex }
//   { kind: 'edit', line, heading, path, before, after }
//   { kind: 'file', line, heading, path, text, append? }
//   { kind: 'excerpt', line, heading, format, text, runIndex }
//   { kind: 'excerpt', line, heading, format, text, path }
//   { kind: 'capture', line, heading, captures, runIndex }
// where runIndex is the index in steps of the fence whose output it checks.
// Errors are sentences naming a line; a page with any is not run.
export function readJourney(text) {
  const steps = [];
  const errors = [];
  let heading = '';
  let lastCommand = -1;
  for (const node of walk(parser.parse(withoutFrontmatter(text)))) {
    if (node.type === 'heading') {
      heading = plainText(node).trim();
      continue;
    }
    if (node.type !== 'code') continue;
    const line = node.position.start.line;
    const annotations = parseAnnotations(node.meta);
    const unknown = Object.keys(annotations).filter((key) => !ANNOTATIONS.has(key));
    for (const key of unknown) errors.push(`line ${line}: unknown annotation ${key}`);
    const skip = annotations['test-skip'];
    const expect = annotations['test-expect'];
    const exit = annotations['test-exit'];
    const edit = annotations['test-edit'];
    const excerpt = annotations['test-excerpt'];
    const capture = annotations['test-capture'];
    const file = annotations['test-file'];
    const append = annotations['test-append'];
    const background = annotations['test-background'];
    const backgroundStatus = annotations['test-background-status'];
    const cwd = annotations['test-cwd'];
    const retry = annotations['test-retry'];

    let captures;
    if (capture !== undefined) {
      const pattern = /^(?<before>[^<>]*)(?<placeholder><[a-z][a-z0-9-]*>)(?<after>[^<>]*)$/u;
      captures = node.value.split('\n').map((text) => pattern.exec(text.trimStart())?.groups);
      const names = new Set(captures.map((entry) => entry?.placeholder));
      if (capture !== true || node.lang !== 'text' || excerpt !== true || names.has(undefined) || names.size !== captures.length) {
        errors.push(`line ${line}: test-capture needs a text test-excerpt with one distinct <placeholder> per line`);
        continue;
      }
    }
    if (node.lang === 'sh') {
      if (expect !== undefined) {
        errors.push(`line ${line}: test-expect belongs on an output block, not on an sh fence`);
      }
      if (skip === true || skip === '') {
        errors.push(`line ${line}: test-skip needs a reason, as test-skip="<why this fence is not run>"`);
      }
      if (edit !== undefined) errors.push(`line ${line}: test-edit applies only to diff blocks`);
      if (excerpt !== undefined) {
        errors.push(`line ${line}: test-excerpt belongs on a block the page shows, not on an sh fence`);
      }
      if (file !== undefined) errors.push(`line ${line}: test-file belongs on a block showing the file, not on an sh fence`);
      if (append !== undefined) errors.push(`line ${line}: test-append belongs on a block showing what to add, not on an sh fence`);
      const step = { kind: skip === undefined ? 'run' : 'skip', line, heading, code: node.value };
      if (typeof skip === 'string' && skip !== '') step.reason = skip;
      if (exit !== undefined) {
        if (typeof exit === 'string' && /^\d+$/u.test(exit)) step.exit = Number(exit);
        else errors.push(`line ${line}: test-exit takes an exit status, as test-exit="1"`);
      }
      if (background !== undefined) {
        if (typeof background !== 'string' || !/^https?:\/\/\S+$/u.test(background)) {
          errors.push(
            `line ${line}: test-background takes the URL that answers once the command is ready, as test-background="http://127.0.0.1:4010/"`,
          );
        } else if (exit !== undefined) {
          errors.push(`line ${line}: a test-background fence keeps running, so it cannot also be test-exit`);
        } else if (skip !== undefined) {
          errors.push(`line ${line}: a test-background fence is run, so it cannot also be test-skip`);
        } else step.background = background;
      }
      if (backgroundStatus !== undefined) {
        if (step.background && backgroundStatus === '401') step.backgroundStatus = 401;
        else errors.push(`line ${line}: test-background-status="401" requires a protected test-background URL`);
      }
      if (cwd !== undefined) {
        if (typeof cwd !== 'string' || cwd === '' || cwd.startsWith('/') || cwd.split('/').includes('..')) {
          errors.push(`line ${line}: test-cwd takes a directory inside the reader directory, as test-cwd="first-project"`);
        } else step.cwd = cwd;
      }
      if (retry !== undefined) {
        if (typeof retry !== 'string' || !/^[1-9]\d*$/u.test(retry)) {
          errors.push(`line ${line}: test-retry takes the seconds to keep trying, as test-retry="10"`);
        } else if (exit !== undefined) {
          errors.push(`line ${line}: a test-retry fence runs until its output arrives, so it cannot also be test-exit`);
        } else if (background !== undefined) {
          errors.push(`line ${line}: a test-retry fence runs until its output arrives, so it cannot also be test-background`);
        } else if (skip !== undefined) {
          errors.push(`line ${line}: a test-retry fence is run, so it cannot also be test-skip`);
        } else step.retry = Number(retry);
      }
      lastCommand = steps.push(step) - 1;
      continue;
    }

    if (skip !== undefined) errors.push(`line ${line}: test-skip applies only to sh fences`);
    if (exit !== undefined) errors.push(`line ${line}: test-exit applies only to sh fences`);
    if (background !== undefined) errors.push(`line ${line}: test-background applies only to sh fences`);
    if (backgroundStatus !== undefined) errors.push(`line ${line}: test-background-status applies only to sh fences`);
    if (cwd !== undefined) errors.push(`line ${line}: test-cwd applies only to sh fences`);
    if (retry !== undefined) errors.push(`line ${line}: test-retry applies only to sh fences`);
    if ([file, append, edit, expect, excerpt].filter((value) => value !== undefined).length > 1) {
      errors.push(`line ${line}: a block is one of test-file, test-append, test-edit, test-expect, or test-excerpt`);
      continue;
    }
    if (file !== undefined) {
      const path = titleOf(node.meta);
      if (node.lang === 'diff') errors.push(`line ${line}: test-file takes the whole file; a diff block is test-edit`);
      else if (!path) errors.push(`line ${line}: test-file needs the file path, as title="<path>"`);
      else steps.push({ kind: 'file', line, heading, path, text: `${node.value}\n` });
      continue;
    }
    if (append !== undefined) {
      const path = titleOf(node.meta);
      if (node.lang === 'diff') errors.push(`line ${line}: test-append adds whole lines; a diff block is test-edit`);
      else if (!path) errors.push(`line ${line}: test-append needs the file path, as title="<path>"`);
      else steps.push({ kind: 'file', line, heading, path, text: `${node.value}\n`, append: true });
      continue;
    }
    if (edit !== undefined) {
      const path = titleOf(node.meta);
      const sides = node.lang === 'diff' ? diffSides(node.value) : undefined;
      if (node.lang !== 'diff') errors.push(`line ${line}: test-edit applies only to diff blocks`);
      else if (!path) errors.push(`line ${line}: test-edit needs the file path, as title="<path>"`);
      else if (!sides) errors.push(`line ${line}: every line of a test-edit block starts with -, +, or a space`);
      else if (/^[-+][-+]/mu.test(node.value)) {
        // Expressive Code leaves such a line unmarked, so the reader would see
        // the diff markers as text instead of a removed and an added line.
        errors.push(
          `line ${line}: a test-edit line starts with -- or +- or ++ or -+, which the page shows as plain text; start the change at the indentation it has in the file, with the line above as context`,
        );
      }
      else if (sides.before.join('\n') === sides.after.join('\n')) {
        errors.push(`line ${line}: a test-edit block changes nothing: it needs a - or + line`);
      } else steps.push({ kind: 'edit', line, heading, path, ...sides });
      continue;
    }
    if (expect === undefined && excerpt === undefined) continue;
    let format = 'text';
    if (node.lang === 'json') format = 'json';
    else if (excerpt !== undefined && node.lang === 'yaml') format = 'yaml';
    if (typeof excerpt === 'string' && excerpt !== '') {
      steps.push({ kind: 'excerpt', line, heading, format, text: node.value, path: excerpt });
      continue;
    }
    const annotation = expect !== undefined ? 'test-expect' : 'test-excerpt';
    if (lastCommand === -1) {
      errors.push(`line ${line}: ${annotation} has no sh fence above it to check`);
      continue;
    }
    if (steps[lastCommand].kind === 'skip') {
      errors.push(
        `line ${line}: ${annotation} checks the output of the sh fence at line ${steps[lastCommand].line}, which is skipped`,
      );
      continue;
    }
    if (capture) {
      if (steps[lastCommand].background || steps[lastCommand].retry) {
        errors.push(`line ${line}: test-capture needs a foreground sh fence without test-retry`);
      } else {
        steps.push({ kind: 'capture', line, heading, captures, runIndex: lastCommand });
      }
      continue;
    }
    steps.push({
      kind: expect !== undefined ? 'expect' : 'excerpt',
      line,
      heading,
      format,
      text: node.value,
      runIndex: lastCommand,
    });
  }
  for (const [index, step] of steps.entries()) {
    if (step.retry !== undefined && !steps.some((block) => block.runIndex === index)) {
      errors.push(`line ${step.line}: test-retry needs a test-expect or test-excerpt block below it to say when the output has arrived`);
    }
  }
  return { steps, errors };
}

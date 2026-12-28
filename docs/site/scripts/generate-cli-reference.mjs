import { createHash } from 'node:crypto';
import {
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rename,
  rm,
  unlink,
  writeFile,
} from 'node:fs/promises';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import YAML from 'yaml';

import { workspacePackageVersion } from './archive-lock.mjs';

const scriptPath = fileURLToPath(import.meta.url);
const scriptDir = dirname(scriptPath);
const defaultDocsRoot = resolve(scriptDir, '..');
const defaultRepoRoot = resolve(defaultDocsRoot, '../..');

export const schemaVersion = 'registry.cli-reference/v2';
export const expectedBinaries = [
  'adapter',
  'adapter-job',
  'adapterctl',
  'breg',
  'breg-mcp',
  'breg-review',
  'bregctl',
  'casework',
  'caseworkctl',
  'coordinator',
  'coordinatorctl',
  'discovery',
  'discoveryctl',
  'documents',
  'documentsctl',
  'evidence',
  'evidence-oid4vci',
  'evidence-oid4vp',
  'evidencectl',
  'flow',
  'manifest',
  'messaging',
  'messagingctl',
  'registry-mcp',
  'registry-render',
  'registry-session',
  'registry-transform',
  'rstack',
  'scheduling',
  'schedulingctl',
];

// The reviewed command catalog. registry-cli-docs holds it to the Clap trees.
export const catalogSnapshot = 'crates/registry-cli-docs/catalog.json';
const generatedTree = 'src/content/docs/reference/cli';
const generatedData = 'src/data/generated/cli-reference.json';
const reviewMetadataFile = 'src/data/cli-reference.yaml';
const hiddenCommands = new Set([
  '__dev-supervisor',
  '__worker',
  'bundle-check',
  'bundle-evaluate',
  'prepare-local-relying-procedure',
  'local-audit-last-operation',
]);
const groups = [
  { title: 'Registry Stack local command', binaries: ['rstack'] },
  { title: 'Base Registry Engine', binaries: ['breg', 'bregctl'] },
  // A group with a product is published only by docsets carrying that product
  // (docs/site/src/lib/docset-products.mjs gates its command pages).
  {
    title: 'Base Registry Engine citizen gateway',
    binaries: ['breg-mcp', 'breg-review'],
    product: 'registry-breg-services',
  },
  { title: 'Configurable MCP gateway', binaries: ['registry-mcp'] },
  { title: 'Registry Flow', binaries: ['flow'], product: 'registry-flow' },
  { title: 'Registry Casework', binaries: ['casework', 'caseworkctl'] },
  { title: 'Registry Scheduling', binaries: ['scheduling', 'schedulingctl'] },
  { title: 'Registry Messaging', binaries: ['messaging', 'messagingctl'], product: 'registry-messaging' },
  { title: 'Registry Discovery', binaries: ['discovery', 'discoveryctl'] },
  { title: 'Document Store', binaries: ['documents', 'documentsctl'], product: 'registry-documents' },
  { title: 'Registry Evidence', binaries: ['evidence', 'evidencectl'] },
  { title: 'Evidence credential delivery', binaries: ['evidence-oid4vci'] },
  { title: 'Evidence presentation verifier', binaries: ['evidence-oid4vp'] },
  { title: 'Registry Manifest', binaries: ['manifest'] },
  { title: 'Registry Render', binaries: ['registry-render'] },
  { title: 'Registry Adapter', binaries: ['adapter', 'adapter-job', 'adapterctl', 'registry-transform'], product: 'registry-adapter' },
];

function exactKeys(value, expected, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${label} must be an object`);
  }
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) {
    throw new Error(`${label} must contain exactly ${wanted.join(', ')}`);
  }
}

function nonempty(value, label) {
  if (typeof value !== 'string' || value.trim() === '') {
    throw new Error(`${label} must be a non-empty string`);
  }
}

function stringArray(value, label) {
  if (!Array.isArray(value) || !value.every((entry) => typeof entry === 'string')) {
    throw new Error(`${label} must be an array of strings`);
  }
}

function validateArgument(argument, label) {
  exactKeys(
    argument,
    new Set([
      'display',
      'description',
      'always_required',
      'repeatable',
      'default_values',
      'possible_values',
      'environment',
    ]),
    label,
  );
  nonempty(argument.display, `${label}.display`);
  nonempty(argument.description, `${label}.description`);
  if (typeof argument.always_required !== 'boolean') {
    throw new Error(`${label}.always_required must be a boolean`);
  }
  if (typeof argument.repeatable !== 'boolean') {
    throw new Error(`${label}.repeatable must be a boolean`);
  }
  stringArray(argument.default_values, `${label}.default_values`);
  stringArray(argument.possible_values, `${label}.possible_values`);
  if (argument.environment !== null && typeof argument.environment !== 'string') {
    throw new Error(`${label}.environment must be a string or null`);
  }
}

function validateConstraint(constraint, label) {
  exactKeys(constraint, new Set(['kind', 'when', 'arguments']), label);
  if (
    ![
      'required-exactly-one',
      'required-one-or-more',
      'requires-all',
      'mutually-exclusive',
    ].includes(
      constraint.kind,
    )
  ) {
    throw new Error(
      `${label}.kind must be required-exactly-one, required-one-or-more, requires-all, or mutually-exclusive`,
    );
  }
  if (constraint.when !== null && typeof constraint.when !== 'string') {
    throw new Error(`${label}.when must be a string or null`);
  }
  if (constraint.kind.startsWith('required-') && constraint.when !== null) {
    throw new Error(`${label}.when must be null for required groups`);
  }
  if (constraint.kind === 'requires-all') {
    nonempty(constraint.when, `${label}.when`);
  }
  stringArray(constraint.arguments, `${label}.arguments`);
  if (constraint.arguments.length === 0) {
    throw new Error(`${label}.arguments must not be empty`);
  }
  if (constraint.kind === 'mutually-exclusive') {
    if (constraint.when !== null) {
      throw new Error(`${label}.when must be null for mutually exclusive arguments`);
    }
    if (constraint.arguments.length !== 2) {
      throw new Error(`${label}.arguments must contain exactly two mutually exclusive arguments`);
    }
    const sorted = [...constraint.arguments].sort();
    if (
      sorted[0] === sorted[1] ||
      JSON.stringify(sorted) !== JSON.stringify(constraint.arguments)
    ) {
      throw new Error(`${label}.arguments must be distinct and sorted`);
    }
  }
}

function validateCommand(command, parent, invocations) {
  const label = parent ? `${parent}.subcommands[${command?.name ?? '?'}]` : 'binary';
  exactKeys(
    command,
    new Set([
      'name',
      'invocation',
      'about',
      'long_about',
      'usage',
      'arguments',
      'options',
      'constraints',
      'subcommands',
    ]),
    label,
  );
  nonempty(command.name, `${label}.name`);
  if (!/^[a-z0-9][a-z0-9-]*$/u.test(command.name)) {
    throw new Error(`${label}.name is not a safe command segment`);
  }
  if (hiddenCommands.has(command.name)) {
    throw new Error(`${label} publishes hidden command ${command.name}`);
  }
  const expectedInvocation = parent ? `${parent} ${command.name}` : command.name;
  if (command.invocation !== expectedInvocation) {
    throw new Error(`${label}.invocation must be ${expectedInvocation}`);
  }
  if (invocations.has(command.invocation)) {
    throw new Error(`${label}.invocation is duplicated`);
  }
  invocations.add(command.invocation);
  nonempty(command.about, `${label}.about`);
  if (command.long_about !== null && typeof command.long_about !== 'string') {
    throw new Error(`${label}.long_about must be a string or null`);
  }
  nonempty(command.usage, `${label}.usage`);
  for (const field of ['arguments', 'options', 'constraints', 'subcommands']) {
    if (!Array.isArray(command[field])) {
      throw new Error(`${label}.${field} must be an array`);
    }
  }
  command.arguments.forEach((argument, index) =>
    validateArgument(argument, `${label}.arguments[${index}]`),
  );
  command.options.forEach((argument, index) =>
    validateArgument(argument, `${label}.options[${index}]`),
  );
  command.constraints.forEach((constraint, index) =>
    validateConstraint(constraint, `${label}.constraints[${index}]`),
  );
  command.subcommands.forEach((subcommand) =>
    validateCommand(subcommand, command.invocation, invocations),
  );
}

export function validateCatalog(catalog) {
  exactKeys(
    catalog,
    new Set(['schema_version', 'source_version', 'binaries']),
    'CLI reference catalog',
  );
  if (catalog.schema_version !== schemaVersion) {
    throw new Error(`CLI reference catalog must use ${schemaVersion}`);
  }
  nonempty(catalog.source_version, 'CLI reference catalog.source_version');
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/u.test(catalog.source_version)) {
    throw new Error('CLI reference catalog.source_version must be a semantic version');
  }
  if (!Array.isArray(catalog.binaries)) {
    throw new Error('CLI reference catalog binaries must be an array');
  }
  const names = catalog.binaries.map((binary) => binary.name);
  if (JSON.stringify(names) !== JSON.stringify(expectedBinaries)) {
    throw new Error(`CLI reference binaries must be ${expectedBinaries.join(', ')}`);
  }
  const invocations = new Set();
  catalog.binaries.forEach((binary) => validateCommand(binary, null, invocations));
  return catalog;
}

export function catalogDigest(catalog) {
  validateCatalog(catalog);
  return createHash('sha256').update(JSON.stringify(catalog)).digest('hex');
}

function validCalendarDate(value) {
  if (!/^\d{4}-\d{2}-\d{2}$/u.test(value)) return false;
  const [year, month, day] = value.split('-').map(Number);
  const date = new Date(Date.UTC(year, month - 1, day));
  return date.getUTCFullYear() === year
    && date.getUTCMonth() === month - 1
    && date.getUTCDate() === day;
}

// Binary metadata lists are closed over the catalog, so publication and
// availability records cannot silently retain a removed or misspelled binary.
function validateBinaryMetadata(values, field, catalog) {
  const label = `CLI reference review metadata.${field}`;
  stringArray(values, label);
  if (new Set(values).size !== values.length) {
    throw new Error(`${label} contains duplicates`);
  }
  if (catalog) {
    const known = new Set(catalog.binaries.map((binary) => binary.name));
    if (values.some((name) => !known.has(name))) {
      throw new Error(`${label} contains an unknown binary`);
    }
  }
}

export function validateReviewMetadata(metadata, catalog = null) {
  const optionalFields = ['unreviewed_binaries', 'source_build_only_binaries'];
  const optional = metadata && typeof metadata === 'object'
    ? optionalFields.filter((field) => Object.hasOwn(metadata, field))
    : [];
  exactKeys(metadata, new Set(['status', 'last_reviewed', ...optional]), 'CLI reference review metadata');
  for (const field of optional) validateBinaryMetadata(metadata[field], field, catalog);
  if (!['draft', 'current'].includes(metadata.status)) {
    throw new Error('CLI reference review metadata.status must be draft or current');
  }
  nonempty(metadata.last_reviewed, 'CLI reference review metadata.last_reviewed');
  if (metadata.last_reviewed === 'unreviewed') {
    if (metadata.status !== 'draft') {
      throw new Error('unreviewed CLI reference metadata must be draft');
    }
    return metadata;
  }
  if (!validCalendarDate(metadata.last_reviewed)) {
    throw new Error('CLI reference review metadata.last_reviewed must be unreviewed or YYYY-MM-DD');
  }
  return metadata;
}

async function loadReviewMetadata(docsRoot) {
  const path = resolve(docsRoot, reviewMetadataFile);
  let metadata;
  try {
    metadata = YAML.parse(await readFile(path, 'utf8'));
  } catch (error) {
    throw new Error(`${reviewMetadataFile} could not be read: ${error.message}`);
  }
  return validateReviewMetadata(metadata);
}

// The snapshot omits the workspace version so a release bump leaves it alone;
// the pages still name the version they were generated for.
export async function loadCatalog(repoRoot) {
  let snapshot;
  try {
    snapshot = JSON.parse(await readFile(resolve(repoRoot, catalogSnapshot), 'utf8'));
  } catch (error) {
    throw new Error(`${catalogSnapshot} could not be read: ${error.message}`);
  }
  exactKeys(snapshot, new Set(['schema_version', 'binaries']), 'CLI reference catalog snapshot');
  return {
    schema_version: snapshot.schema_version,
    source_version: workspacePackageVersion(
      await readFile(resolve(repoRoot, 'Cargo.toml'), 'utf8'),
    ),
    binaries: snapshot.binaries,
  };
}

function sentence(value) {
  return /[.!?]$/u.test(value) ? value : `${value}.`;
}

function inlineCode(value) {
  return value.includes('`') ? `\`\`${value}\`\`` : `\`${value}\``;
}

// MDX reads `{` and `}` as expression delimiters and `<` as the start of JSX,
// so help text escapes them, and the backslash first so a backslash already in
// the text stays literal. A code span renders its contents verbatim, so it
// passes through unchanged: its opening run of backticks closes at the next run
// of the same length, and a run that never closes is ordinary text.
function mdxText(value) {
  const escape = (text) => text.replace(/[\\{}<]/gu, (character) => `\\${character}`);
  let rendered = '';
  let index = 0;
  while (index < value.length) {
    const open = value.indexOf('`', index);
    if (open === -1) break;
    let afterOpen = open;
    while (value[afterOpen] === '`') afterOpen += 1;
    const ticks = afterOpen - open;
    let close = value.indexOf('`', afterOpen);
    while (close !== -1) {
      let afterClose = close;
      while (value[afterClose] === '`') afterClose += 1;
      if (afterClose - close === ticks) break;
      close = value.indexOf('`', afterClose);
    }
    rendered += escape(value.slice(index, open));
    if (close === -1) {
      rendered += value.slice(open, afterOpen);
      index = afterOpen;
    } else {
      rendered += value.slice(open, close + ticks);
      index = close + ticks;
    }
  }
  return rendered + escape(value.slice(index));
}

function proseText(value) {
  return mdxText(sentence(value));
}

function tableText(value) {
  return mdxText(value).replaceAll('|', '\\|').replaceAll('\n', ' ');
}

// A pipe splits a Markdown table cell even inside a code span, including
// Clap's display of alternatives such as `<--left|--right>`.
function tableCode(value) {
  return tableText(inlineCode(value));
}

function values(values) {
  return values.length === 0 ? 'n/a' : values.map(tableCode).join(', ');
}

function frontmatter(title, description, reviewMetadata) {
  const draft = reviewMetadata.status === 'draft' ? '\ndraft: true' : '';
  return `---
title: ${JSON.stringify(title)}
description: ${JSON.stringify(description)}
status: ${reviewMetadata.status}${draft}
owner: registry-docs
source_repos:
  - registry-stack
last_reviewed: ${JSON.stringify(reviewMetadata.last_reviewed)}
doc_type: reference
locale: en
standards_referenced: []
---`;
}

function commandPath(command) {
  const [binary, ...segments] = command.invocation.split(' ');
  return segments.length === 0
    ? `${binary}.mdx`
    : join(binary, ...segments.slice(0, -1), `${segments.at(-1)}.mdx`);
}

function routePath(sourcePath) {
  return sourcePath === 'index.mdx' ? '' : sourcePath.slice(0, -'.mdx'.length);
}

function commandLink(from, command) {
  const source = routePath(from);
  const target = routePath(commandPath(command));
  let path = relative(source, target).split(sep).join('/');
  if (!path.startsWith('.')) path = `./${path}`;
  return `${path}/`;
}

function argumentTable(entries, heading, firstColumn) {
  if (entries.length === 0) return '';
  const showsRepeatability = entries.some((argument) => argument.repeatable);
  const rows = entries.map((argument) =>
    [
      tableCode(argument.display),
      argument.always_required ? 'Yes' : 'No',
      ...(showsRepeatability ? [argument.repeatable ? 'Yes' : 'No'] : []),
      values(argument.default_values),
      values(argument.possible_values),
      argument.environment === null ? 'n/a' : tableCode(argument.environment),
      tableText(argument.description || 'n/a'),
    ].join(' | '),
  );
  const columns = [firstColumn, 'Always required'];
  if (showsRepeatability) columns.push('Repeatable');
  columns.push('Default', 'Values', 'Environment', 'Description');
  return `
## ${heading}

| ${columns.join(' | ')} |
| ${columns.map(() => '---').join(' | ')} |
${rows.map((row) => `| ${row} |`).join('\n')}
`;
}

function constraintTable(constraints) {
  if (constraints.length === 0) return '';
  const rows = constraints.map((constraint) => {
    if (constraint.kind === 'mutually-exclusive') {
      const [left, right] = constraint.arguments.map(tableCode);
      return `| Command invocation | ${left} and ${right} cannot be used together. |`;
    }
    if (constraint.kind === 'required-exactly-one') {
      const requirement =
        constraint.arguments.length === 1
          ? `${tableCode(constraint.arguments[0])} is required.`
          : `Exactly one of ${values(constraint.arguments)} is required.`;
      return `| Command invocation | ${requirement} |`;
    }
    if (constraint.kind === 'required-one-or-more') {
      const requirement =
        constraint.arguments.length === 1
          ? `${tableCode(constraint.arguments[0])} is required.`
          : `One or more of ${values(constraint.arguments)} are required.`;
      return `| Command invocation | ${requirement} |`;
    }
    const requirement =
      constraint.arguments.length === 1
        ? `${tableCode(constraint.arguments[0])} is required.`
        : `All of ${values(constraint.arguments)} are required.`;
    return `| ${tableCode(constraint.when)} is present | ${requirement} |`;
  });
  return `
## Constraints

| Condition | Requirement |
| --- | --- |
${rows.join('\n')}
`;
}

function renderCommand(command, catalog, reviewMetadata, sourceDigest, sourceBuildOnly) {
  const path = commandPath(command);
  const lines = [
    frontmatter(
      `${command.invocation} command reference`,
      `Generated syntax and options for ${command.invocation}.`,
      reviewMetadata,
    ),
    '',
    '{/* Generated from crates/registry-cli-docs/catalog.json and the workspace version in Cargo.toml by scripts/generate-cli-reference.mjs. Run npm run generate. */}',
    '',
    proseText(command.about),
    '',
    '## Contract status',
    '',
    `This page is generated from the public Clap command tree for Registry Stack source version ${inlineCode(catalog.source_version)} and catalog SHA-256 ${inlineCode(sourceDigest)}. Hidden implementation commands are omitted.`,
  ];
  if (sourceBuildOnly) {
    lines.push(
      '',
      '## Availability',
      '',
      `Build ${inlineCode(command.invocation.split(' ')[0])} from the exact Registry Stack source revision you intend to operate. It has no numbered-release asset, installer component, ${inlineCode('rstack')} component, or container image.`,
    );
  }
  if (command.long_about !== null) {
    lines.push('', '## Description', '', proseText(command.long_about));
  }
  lines.push('', '## Usage', '', '```text', command.usage, '```');
  lines.push(constraintTable(command.constraints));

  if (command.subcommands.length > 0) {
    lines.push(
      '',
      '## Commands',
      '',
      '| Command | Description |',
      '| --- | --- |',
      ...command.subcommands.map(
        (subcommand) =>
          `| [${inlineCode(subcommand.name)}](${commandLink(path, subcommand)}) | ${tableText(subcommand.about)} |`,
      ),
    );
  }
  lines.push(argumentTable(command.arguments, 'Arguments', 'Argument'));
  lines.push(argumentTable(command.options, 'Options', 'Option'));
  lines.push(
    '## Generation contract',
    '',
    'After changing a public command, argument, option, default, environment binding, or help description, run `cargo run --locked -p registry-cli-docs -- --write`, commit `crates/registry-cli-docs/catalog.json`, then run `npm run generate` from `docs/site`.',
    '',
  );
  const rendered = lines
    .filter((line, index) => line !== '' || lines[index - 1] !== '')
    .join('\n')
    .replace(/\n{3,}/gu, '\n\n');
  return `${rendered.trimEnd()}\n`;
}

function renderIndex(catalog, reviewMetadata, sourceDigest) {
  const binaries = new Map(catalog.binaries.map((binary) => [binary.name, binary]));
  const sourceBuildOnly = new Set(reviewMetadata.source_build_only_binaries ?? []);
  const lines = [
    frontmatter(
      'Command-line interfaces',
      'Generated command references for Registry Stack binaries.',
      reviewMetadata,
    ),
    '',
    '{/* Generated from crates/registry-cli-docs/catalog.json and the workspace version in Cargo.toml by scripts/generate-cli-reference.mjs. Run npm run generate. */}',
    '',
    'Use these generated references for exact command syntax, arguments, options, defaults, and environment bindings.',
    '',
    '## Contract status',
    '',
    `The pages in this section are generated from the public Clap command trees for Registry Stack source version ${inlineCode(catalog.source_version)} and catalog SHA-256 ${inlineCode(sourceDigest)}. Hidden implementation commands are omitted.`,
  ];
  for (const group of groups) {
    const published = group.binaries.filter((name) => !(reviewMetadata.unreviewed_binaries ?? []).includes(name));
    if (published.length === 0) continue;
    if (group.product) lines.push('', `<DocsetProduct product="${group.product}">`);
    lines.push('', `## ${group.title}`, '', '| Binary | Description |', '| --- | --- |');
    for (const name of published) {
      const binary = binaries.get(name);
      const availability = sourceBuildOnly.has(name)
        ? ' Source build only; no numbered-release asset, installer component, `rstack` component, or container image.'
        : '';
      lines.push(`| [${inlineCode(name)}](./${name}/) | ${tableText(binary.about)}${availability} |`);
    }
    if (group.product) lines.push('', '</DocsetProduct>');
  }
  lines.push(
    '',
    '## Generation contract',
    '',
    'After changing a supported command-line surface, run `cargo run --locked -p registry-cli-docs -- --write`, commit `crates/registry-cli-docs/catalog.json`, then run `npm run generate` from `docs/site`. The `registry-cli-docs` snapshot test holds that catalog to the Clap definitions, and the docs check holds these pages to the catalog.',
    '',
  );
  return `${lines.join('\n').trimEnd()}\n`;
}

export function renderCatalog(catalog, reviewMetadata) {
  validateCatalog(catalog);
  const sourceDigest = catalogDigest(catalog);
  validateReviewMetadata(reviewMetadata, catalog);
  const sourceBuildOnly = new Set(reviewMetadata.source_build_only_binaries ?? []);
  const files = new Map([['index.mdx', renderIndex(catalog, reviewMetadata, sourceDigest)]]);
  for (const binary of catalog.binaries) {
    // Existing deployments still need these commands in rstack's offline help.
    // The current site redirects their retired pages to the Flow transition.
    if (binary.name === 'coordinator' || binary.name === 'coordinatorctl') continue;
    const metadata = (reviewMetadata.unreviewed_binaries ?? []).includes(binary.name)
      ? { ...reviewMetadata, status: 'draft', last_reviewed: 'unreviewed' }
      : reviewMetadata;
    const addBinary = (command) => {
      files.set(
        commandPath(command),
        renderCommand(
          command,
          catalog,
          metadata,
          sourceDigest,
          sourceBuildOnly.has(binary.name),
        ),
      );
      command.subcommands.forEach(addBinary);
    };
    addBinary(binary);
  }
  return files;
}

async function filesBelow(root, prefix = '') {
  const found = new Map();
  for (const entry of await readdir(root, { withFileTypes: true })) {
    const path = join(root, entry.name);
    const relativePath = join(prefix, entry.name).split(sep).join('/');
    if (entry.isDirectory()) {
      for (const [name, contents] of await filesBelow(path, relativePath)) {
        found.set(name, contents);
      }
    } else if (entry.isFile()) {
      found.set(relativePath, await readFile(path, 'utf8'));
    }
  }
  return found;
}

function compareFiles(actual, expected, label) {
  const actualNames = [...actual.keys()].sort();
  const expectedNames = [...expected.keys()].sort();
  if (JSON.stringify(actualNames) !== JSON.stringify(expectedNames)) {
    throw new Error(`${label} file set is stale; run npm run generate`);
  }
  for (const name of expectedNames) {
    if (actual.get(name) !== expected.get(name)) {
      throw new Error(`${label}/${name} is stale; run npm run generate`);
    }
  }
}

async function writeTree(root, files) {
  const parent = dirname(root);
  await mkdir(parent, { recursive: true });
  const staging = await mkdtemp(join(parent, '.cli-reference-'));
  try {
    for (const [name, contents] of files) {
      const target = join(staging, name);
      await mkdir(dirname(target), { recursive: true });
      await writeFile(target, contents, 'utf8');
    }
    await rm(root, { recursive: true, force: true });
    await rename(staging, root);
  } catch (error) {
    await rm(staging, { recursive: true, force: true });
    throw error;
  }
}

async function writeAtomic(path, contents) {
  await mkdir(dirname(path), { recursive: true });
  const temporary = `${path}.tmp-${process.pid}`;
  try {
    await writeFile(temporary, contents, 'utf8');
    await rename(temporary, path);
  } finally {
    await unlink(temporary).catch(() => {});
  }
}

export async function generateCliReference(
  docsRoot = defaultDocsRoot,
  repoRoot = defaultRepoRoot,
  { check = false, load = loadCatalog } = {},
) {
  const catalog = validateCatalog(await load(repoRoot));
  const reviewMetadata = await loadReviewMetadata(docsRoot);
  const pages = renderCatalog(catalog, reviewMetadata);
  const data = `${JSON.stringify(catalog, null, 2)}\n`;
  const treePath = resolve(docsRoot, generatedTree);
  const dataPath = resolve(docsRoot, generatedData);

  if (check) {
    compareFiles(await filesBelow(treePath), pages, generatedTree);
    if ((await readFile(dataPath, 'utf8')) !== data) {
      throw new Error(`${generatedData} is stale; run npm run generate`);
    }
    return;
  }
  await writeTree(treePath, pages);
  await writeAtomic(dataPath, data);
}

if (process.argv[1] === scriptPath) {
  const unknown = process.argv.slice(2).filter((argument) => argument !== '--check');
  if (unknown.length > 0) {
    throw new Error(`unknown argument ${unknown[0]}`);
  }
  await generateCliReference(defaultDocsRoot, defaultRepoRoot, {
    check: process.argv.includes('--check'),
  });
}

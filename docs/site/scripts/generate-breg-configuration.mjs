// Base Registry Engine config shapes come from the committed Rust-generated schemas.
import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';

import { collectFields, FORMAT_VERSION, publishJson } from './configuration-reference.mjs';

const scriptDir = dirname(fileURLToPath(import.meta.url));
const defaultDocsRoot = resolve(scriptDir, '..');
const defaultRepoRoot = resolve(defaultDocsRoot, '../..');

const contract = (status, reference, root = 'products/breg/generated') => (entry) => ({
  ...entry,
  file: `${root}/${entry.file}`,
  status,
  reference: `docs/site/src/content/docs/${reference ?? entry.reference}`,
});

export const CONTRACTS = [
  { id: 'project', title: 'registry.yaml', file: 'authoring/registry-project.schema.json' },
  { id: 'module', title: 'modules/<name>/module.yaml', file: 'authoring/registry-module.schema.json' },
  { id: 'runtime', title: 'runtime.yaml', file: 'runtime/runtime.schema.json' },
].map(contract('beta', 'configure/breg.mdx'));

// Development inputs and saved reports, published by the registry-rstack-dev
// `dev-schema` example under products/platform/generated/dev.
const DEV_CONTRACTS = [
  {
    id: 'rstack-dev',
    title: 'dev.yaml',
    file: 'dev.v1alpha1.schema.json',
    reference: 'reference/breg-configuration.mdx',
  },
  {
    id: 'rstack-service',
    title: 'service.yaml',
    file: 'service.v1alpha1.schema.json',
    reference: 'configure/run-a-project-with-rstack-dev.mdx',
  },
  {
    id: 'rstack-journeys',
    title: 'dev-journeys.yaml',
    file: 'journeys.v1alpha1.schema.json',
    reference: 'configure/run-a-project-with-rstack-dev.mdx',
  },
  {
    id: 'rstack-access-report',
    title: 'Saved access-report.json',
    file: 'access-report.v1alpha1.schema.json',
    reference: 'configure/run-a-project-with-rstack-dev.mdx',
  },
].map(contract('tooling', undefined, 'products/platform/generated/dev'));

// Adopter tooling files and saved reports, published by the `tool-schema`
// example under products/breg/generated/tools.
const BREG_TOOL_CONTRACTS = [
  {
    id: 'example-scenarios',
    title: 'examples/scenarios.json',
    file: 'tools/example-scenarios.v1alpha1.schema.json',
    reference: 'tutorials/first-breg.mdx',
  },
  {
    id: 'journeys',
    title: 'tests/journeys.yaml',
    file: 'tools/journeys.v1.schema.json',
    reference: 'configure/breg-journeys.mdx',
  },
  {
    id: 'schema-test-credentials',
    title: '--credentials <file>',
    file: 'tools/schema-test-credentials.v1.schema.json',
    reference: 'operate/breg.mdx',
  },
  {
    id: 'migration-descriptor',
    title: 'modules/<module-id>/migrations/<migration-id>/descriptor.json',
    file: 'tools/migration-descriptor.v1alpha1.schema.json',
    reference: 'operate/breg-changes.mdx',
  },
  {
    id: 'backup-binding',
    title: '--backup <backupBindingPath>=<binding file>',
    file: 'tools/backup-binding.v1alpha1.schema.json',
    reference: 'operate/breg-changes.mdx',
  },
  {
    id: 'model-selection',
    title: 'model/selection.yaml',
    file: 'tools/model-selection.v1.schema.json',
    reference: 'tutorials/derive-a-registry-from-publicschema.mdx',
  },
  {
    id: 'ctl-report',
    title: 'Saved identity-facts-report.json',
    file: 'tools/ctl-report.v1alpha1.schema.json',
    reference: 'operate/advanced/generate-identity-configuration.mdx',
  },
].map(contract('tooling'));

// The tool files listed in the order an adopter meets them; the generated
// inventory preserves this order.
export const TOOL_CONTRACTS = [...DEV_CONTRACTS, ...BREG_TOOL_CONTRACTS];

// The runtime documents of the supporting services beside the engine.
export const SERVICE_CONTRACTS = [
  contract('beta', 'configure/citizen-chat-assistant.mdx', 'products/platform/generated/mcp-runtime')(
    { id: 'mcp-runtime', title: 'registry-mcp runtime.yaml', file: 'mcp-runtime.schema.json' },
  ),
  contract('beta', 'configure/citizen-chat-assistant.mdx')(
    { id: 'confirmation-runtime', title: 'confirmation runtime.yaml', file: 'confirmation-runtime/runtime.schema.json' },
  ),
];

export const CLIENT_CAPABILITIES = 'products/breg/contracts/client-capabilities.json';
const PROPOSAL_QUERY_TYPE = 'BRegProposalQuery.';
const PROPOSAL_NODE_QUERY = 'BaseRegistryClient.listProposals.query';
const PROPOSAL_PYTHON_QUERY = 'BaseRegistryClient.list_proposals.query';

async function readContracts(repoRoot, contracts) {
  return Promise.all(contracts.map(async (entry) => {
    const schema = parse(await readFile(resolve(repoRoot, entry.file), 'utf8'), {
      intAsBigInt: true,
    });
    const fields = collectFields(schema);
    if (fields.length === 0) throw new Error(`${entry.file} has no configuration fields`);
    return { ...entry, field_count: fields.length, fields };
  }));
}

// The Proposal list query keys the client capability inventory binds: every
// option whose Rust binding is a `BRegProposalQuery` member, in inventory order.
export function proposalQueryKeys(inventory) {
  const bindings = inventory.queryOptionBindings;
  if (bindings === null || typeof bindings !== 'object') {
    throw new Error(`${CLIENT_CAPABILITIES} has no queryOptionBindings`);
  }
  const keys = [];
  for (const [key, binding] of Object.entries(bindings)) {
    const rust = binding.rust.filter((name) => name.startsWith(PROPOSAL_QUERY_TYPE));
    if (rust.length === 0) continue;
    if (!binding.node.includes(PROPOSAL_NODE_QUERY) || !binding.python.includes(PROPOSAL_PYTHON_QUERY)) {
      throw new Error(`${CLIENT_CAPABILITIES}: ${key} lacks the Proposal list query binding for Node or Python`);
    }
    keys.push({ key, rust, node: [PROPOSAL_NODE_QUERY], python: [PROPOSAL_PYTHON_QUERY] });
  }
  if (keys.length === 0) throw new Error(`${CLIENT_CAPABILITIES} binds no Proposal list query key`);
  return keys;
}

export async function buildBRegConfiguration(repoRoot = defaultRepoRoot) {
  const inventory = JSON.parse(await readFile(resolve(repoRoot, CLIENT_CAPABILITIES), 'utf8'));
  return {
    format_version: FORMAT_VERSION,
    generator: 'docs/site/scripts/generate-breg-configuration.mjs',
    contracts: await readContracts(repoRoot, CONTRACTS),
    tools: await readContracts(repoRoot, TOOL_CONTRACTS),
    services: await readContracts(repoRoot, SERVICE_CONTRACTS),
    client_proposal_query: { file: CLIENT_CAPABILITIES, keys: proposalQueryKeys(inventory) },
  };
}

export async function generateBRegConfiguration(
  docsRoot = defaultDocsRoot,
  repoRoot = defaultRepoRoot,
) {
  const document = await buildBRegConfiguration(repoRoot);
  await publishJson(resolve(docsRoot, 'src/data/generated/breg-configuration.json'), document);
  const schemas = [...document.contracts, ...document.tools, ...document.services];
  const total = schemas.reduce((sum, entry) => sum + entry.field_count, 0);
  console.log(`Generated BReg configuration reference for ${total} key paths across ${schemas.length} schemas.`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await generateBRegConfiguration();
}

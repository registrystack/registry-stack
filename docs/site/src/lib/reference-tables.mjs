// Expand generated references for machine-readable Markdown.
// Other MDX remains the responsibility of the normal Astro renderer.
import breg from '../data/generated/breg-configuration.json' with { type: 'json' };
import casework from '../data/generated/casework-configuration.json' with { type: 'json' };
import coordinator from '../data/generated/coordinator-configuration.json' with { type: 'json' };
import documents from '../data/generated/documents-configuration.json' with { type: 'json' };
import evidence from '../data/generated/evidence-configuration.json' with { type: 'json' };
import messaging from '../data/generated/messaging-configuration.json' with { type: 'json' };
import render from '../data/generated/render-configuration.json' with { type: 'json' };
import scheduling from '../data/generated/scheduling-configuration.json' with { type: 'json' };
import formats from '../data/generated/configuration-formats.json' with { type: 'json' };
import docsets from '../data/generated/docsets.json' with { type: 'json' };
import breg_api from '../data/generated/breg-api.json' with { type: 'json' };
import casework_api from '../data/generated/casework-api.json' with { type: 'json' };
import scheduling_api from '../data/generated/scheduling-api.json' with { type: 'json' };
import messaging_api from '../data/generated/messaging-api.json' with { type: 'json' };
import coordinator_api from '../data/generated/coordinator-api.json' with { type: 'json' };
import breg_events from '../data/generated/breg-events.json' with { type: 'json' };
import { configurationFormatChecks } from './configuration-format-checks.mjs';
import { eventConfiguration } from './breg-event-reference.mjs';
import { docsetHasProduct, selectedDocset } from './docset-products.mjs';

const generated = {
  'breg-api': breg_api,
  'casework-api': casework_api,
  'scheduling-api': scheduling_api,
  'messaging-api': messaging_api,
  'coordinator-api': coordinator_api,
  'breg-events': breg_events,
};

function markdownTable({ columns, rows }) {
  const cell = (value) => value.replaceAll('|', '\\|').replace(/\r?\n/g, '<br>');
  const row = (values) => `| ${values.map(cell).join(' | ')} |`;
  return [row(columns), row(columns.map(() => '---')), ...rows.map(row)].join('\n');
}

// The registry names each check page. Render repeats its checks in the operator guide.
const checkPages = new Map(formats.products.filter(product => product.checkPage)
  .map(product => [product.checkPage, product.id]));
checkPages.set('operate/registry-render', 'render');

// Only these pages display every contract. Other pages select part of a
// generated file, sometimes from a different group in the same file.
const fullReferences = new Map([
  ['reference/breg-configuration', breg],
  ['reference/coordinator-configuration', coordinator],
  ['reference/documents-configuration', documents],
  ['reference/messaging-configuration', messaging],
  ['reference/render-configuration', render],
  ['reference/scheduling-configuration', scheduling],
]);
const singleReferences = new Map([
  ['reference/breg-configuration', { group: 'tools', entries: breg.tools }],
  ['configure/breg-mcp', { group: 'services', entries: breg.services }],
  ['reference/casework-configuration', { group: 'contracts', entries: casework.contracts }],
  ['configure/evidence-oid4vci', { group: 'contracts', entries: evidence.contracts }],
  ['configure/evidence-oid4vp', { group: 'contracts', entries: evidence.contracts }],
]);

// Match the authored selectors without evaluating MDX. Unknown expressions
// must fail rather than silently publishing all fields from a product.
function configurationContracts(page, tag) {
  const selection = tag.match(/\bcontracts\s*=\s*\{([^}]+)\}/)?.[1].replace(/\s+/g, '').replaceAll('"', "'");
  const full = fullReferences.get(page);
  if (full && selection === 'reference.contracts') return full.contracts;
  if (page === 'reference/breg-api' && selection === 'eventConfiguration(configuration)') return eventConfiguration(breg);
  const single = singleReferences.get(page);
  const filter = selection?.match(/^reference\.(contracts|tools|services)\.filter\(\(contract\)=>contract\.id==='([\w-]+)',?\)$/);
  if (single && filter && filter[1] === single.group) {
    const contract = single.entries.find(({ id }) => id === filter[2]);
    if (contract) return [contract];
  }
  if (page === 'configure/casework') {
    const list = selection?.match(/^reference\.contracts\.filter\(\(contract\)=>\[('[\w-]+'(?:,'[\w-]+')*)\]\.includes\(contract\.id\),?\)$/);
    if (list) {
      const ids = list[1].replaceAll("'", '').split(',');
      const contracts = casework.contracts.filter(({ id }) => ids.includes(id));
      if (contracts.length === ids.length) return contracts;
    }
  }
  if (page === 'reference/evidence-configuration') {
    const exclusions = selection?.match(/^reference\.contracts\.filter\(\(contract\)=>contract\.id!=='([\w-]+)'&&contract\.id!=='([\w-]+)',?\)$/);
    if (exclusions) {
      const contracts = evidence.contracts.filter(({ id }) => !exclusions.slice(1).includes(id));
      if (contracts.length === evidence.contracts.length - 2) return contracts;
    }
  }
  throw new Error(`Unknown configuration reference selection on ${page}: ${selection}`);
}

const code = (value) => `\`${value}\``;
const bounds = (groups) => groups.map((group) => group.map(code).join(' and ') || 'No bound').join(' or ');
const formatFiles = ({ title, files }) => [title, ...files.map(code)].join('\n');

function formatChecksTable(page, tag) {
  const product = tag.match(/^<ConfigurationFormatChecks\s+product\s*=\s*(["'])([\w-]+)\1\s*\/>$/)?.[2];
  if (!product || checkPages.get(page) !== product) {
    throw new Error(`Invalid configuration format product on ${page}`);
  }
  const rows = configurationFormatChecks(product).map(format => [
    formatFiles(format), format.check ? code(format.check) : 'None',
  ]);
  return markdownTable({ columns: ['Format and files', 'Check command'], rows });
}

function formatsIndex() {
  const docset = selectedDocset(docsets);
  const label = value => value[0].toUpperCase() + value.slice(1).replaceAll('-', ' ');
  const columns = ['Format and files', 'Audience', 'Header', 'Schema `$id`', 'Check command', 'Stability'];
  const sections = [];
  for (const product of formats.products) {
    if (product.docsetProduct && !docsetHasProduct(docset, product.docsetProduct)) continue;
    const rows = configurationFormatChecks(product.id).map(format => {
      let header = 'None';
      if (format.apiVersion || format.kind) {
        header = [format.apiVersion ? code('apiVersion: ' + format.apiVersion) : 'No apiVersion',
          format.kind ? code('kind: ' + format.kind) : 'No kind'].join('\n');
      } else if (format.exceptionClass) {
        header = label(format.exceptionClass) + '\nNo Registry Stack header';
      }
      let schema = format.schemaId ? code(format.schemaId) : 'None';
      if (format.schemaPath) schema += '\nSource copy: ' + code(format.schemaPath);
      let check = format.check ? code(format.check) : 'None';
      if (format.check && product.checkPage) {
        const fragment = /^(products|reference\/cli)\//.test(product.checkPage) ? '' : '#check-' + format.id.replace('/', '-');
        check += `\n[${product.title} reference](../../${product.checkPage}/${fragment})`;
      } else if (format.check) check += '\nAdd `--help` for options.';
      return [formatFiles(format), label(format.audience), header, schema, check, label(format.stability)];
    });
    if (!rows.length) continue;
    sections.push('### ' + product.title);
    if (product.references.length) {
      sections.push(product.references.map(ref => `[${ref.label}](../../${ref.page}/)`).join(', '));
    }
    sections.push(markdownTable({ columns, rows }));
  }
  return sections.join('\n\n');
}

function coordinatorOperations() {
  const columns = ['Operation', 'Product', 'Effect', 'Recovery', 'Read receipt', 'Key', 'Completion'];
  const rows = coordinator.operations.map(op => [
    code(op.id), op.product, op.effect, code(op.recovery), op.read_receipt ? 'Yes' : 'No',
    op.key_requirement, op.completion ? code(op.completion) : 'None',
  ]);
  return markdownTable({ columns, rows });
}

function configurationTable(contract, compact) {
  const columns = ['Key path', 'Type', 'Required', 'Accepted values', 'Constraints', 'Description'];
  const rows = contract.fields.map((field) => {
    const values = [field.values?.map(code).join(', ') ?? 'Not specified'];
    if (field.values_conditional) values.push('A rule elsewhere fixes this value in some cases.');
    if (field.defaults.length) values.push(`Schema default, where declared: ${field.defaults.map(code).join(' or ')}`);
    const constraints = [bounds(field.constraints)];
    if (field.conditional_constraints.length) {
      constraints.push(`where a rule elsewhere applies: ${bounds(field.conditional_constraints)}`);
    }
    const description = [field.description];
    if (field.runtime_validation) description.push(`Runtime check: ${field.runtime_validation}`);
    return [code(field.key_path), field.type ?? 'Not specified', field.required, values.join('\n'),
      constraints.filter(Boolean).join(' and ') || 'None specified', description.filter(Boolean).join('\n')];
  });
  const table = markdownTable({ columns, rows });
  return compact ? table : `## ${code(contract.title)}\n\nGenerated from ${code(contract.file)} (${contract.status}).\n\n${table}`;
}

/** @param {string} body @param {Record<string, Array<{id: string, columns: string[], rows: string[][]}>>} [sources] @param {string} [page] */
export function expandReferenceTables(body, sources, page) {
  const configuration = checkPages.has(page) || singleReferences.has(page) || fullReferences.has(page) ||
    page === 'reference/breg-api';
  const parts = configuration ? /([ \t]*<Configuration(?:Reference|FormatChecks)\b[\s\S]*?\/>|.*(?:\r?\n|$))/ : /(.*(?:\r?\n|$))/;
  let fence;
  return body.split(parts).filter(Boolean).map((line, index, lines) => {
    const marker = line.match(/^\s*(`{3,}|~{3,})/);
    if (marker) {
      if (!fence) fence = marker[1];
      else if (marker[1][0] === fence[0] && marker[1].length >= fence.length) fence = undefined;
      return line;
    }
    if (fence) return line;
    if (page === 'reference/configuration-files') {
      return line.replace(/<ConfigurationFormatsTable\s+products=\{formats\.products\}\s*\/>/, formatsIndex);
    }
    if (page === 'reference/coordinator-configuration') {
      line = line.replace(/<CoordinatorOperationsTable\s*\/>/, coordinatorOperations)
        .replace(/\{reference\.operations\[0\]\.(maximum_call_attempts|attempt_timeout_seconds)\}/g,
          (_, field) => String(coordinator.operations[0][field]));
    }
    if (configuration && line.trimStart().startsWith('<Configuration')) {
      const tag = line.trim();
      if (tag.startsWith('<ConfigurationFormatChecks')) return formatChecksTable(page, tag);
      if (tag.startsWith('<ConfigurationReference')) {
        const compact = /\scompact\b/.test(tag);
        return configurationContracts(page, tag).map((contract) => configurationTable(contract, compact)).join('\n\n');
      }
    }
    return line.replace(/<(ApiReferenceTable|EventReferenceTable)\b([^>]*?)\/>/g, (_whole, component, attributes) => {
      const fields = new Map();
      const rest = attributes.replace(/\b(id|source)\s*=\s*(["'])(.*?)\2/g, (_attribute, name, _quote, value) => {
        if (fields.has(name)) throw new Error('Duplicate reference table attribute');
        fields.set(name, value);
        return '';
      });
      if (rest.trim() || !fields.get('id') || (component === 'EventReferenceTable' && fields.has('source'))) {
        throw new Error('Invalid reference table attributes; use a literal id and optional API source');
      }
      const source = component === 'EventReferenceTable' ? 'breg-events' : fields.get('source') ?? 'breg-api';
      const tables = sources ? sources[source] : generated[source];
      const table = tables?.find((entry) => entry.id === fields.get('id'));
      if (!table) throw new Error(`Unknown reference table: ${source}/${fields.get('id')}`);
      // GFM treats the next table's header as a data row without a blank line.
      const adjacent = /^[ \t]*<(?:Api|Event)ReferenceTable\b/.test(lines[index + 1] ?? '');
      return markdownTable(table) + (adjacent ? '\n' : '');
    });
  }).join('');
}

/** Keep Astro's digest consistent with the body machine-readable routes consume. */
export function expandReferenceEntry(entry, generateDigest) {
  if (!entry?.body) return entry;
  const body = expandReferenceTables(entry.body, undefined, entry.id);
  if (body === entry.body) return entry;
  return { ...entry, body, digest: generateDigest({ sourceDigest: entry.digest, body }) };
}

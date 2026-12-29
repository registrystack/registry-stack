// Expand generated references for machine-readable Markdown.
// Other MDX remains the responsibility of the normal Astro renderer.
import breg from '../data/generated/breg-configuration.json' with { type: 'json' };
import evidence from '../data/generated/evidence-configuration.json' with { type: 'json' };
import breg_api from '../data/generated/breg-api.json' with { type: 'json' };
import casework_api from '../data/generated/casework-api.json' with { type: 'json' };
import booking_api from '../data/generated/booking-api.json' with { type: 'json' };
import notifications_api from '../data/generated/notifications-api.json' with { type: 'json' };
import breg_events from '../data/generated/breg-events.json' with { type: 'json' };
import { configurationFormatChecks } from './configuration-format-checks.mjs';

const generated = {
  'breg-api': breg_api,
  'casework-api': casework_api,
  'booking-api': booking_api,
  'notifications-api': notifications_api,
  'breg-events': breg_events,
};

function markdownTable({ columns, rows }) {
  const cell = (value) => value.replaceAll('|', '\\|').replace(/\r?\n/g, '<br>');
  const row = (values) => `| ${values.map(cell).join(' | ')} |`;
  return [row(columns), row(columns.map(() => '---')), ...rows.map(row)].join('\n');
}

// Match the selections on the two configuration pages without evaluating MDX.
// Supporting services and tools have their own pages in the same generated data.
function configurationContracts(page, tag) {
  const selection = tag.match(/\bcontracts\s*=\s*\{([^}]+)\}/)?.[1].replace(/\s+/g, '').replaceAll('"', "'");
  if (page === 'reference/evidence-configuration') {
    const exclusions = selection?.match(/^reference\.contracts\.filter\(\(contract\)=>contract\.id!=='([\w-]+)'&&contract\.id!=='([\w-]+)',?\)$/);
    if (exclusions) return evidence.contracts.filter(({ id }) => !exclusions.slice(1).includes(id));
  } else {
    if (selection === 'reference.contracts') return breg.contracts;
    const tool = selection?.match(/^reference\.tools\.filter\(\(contract\)=>contract\.id==='([\w-]+)',?\)$/);
    const contract = tool && breg.tools.find(({ id }) => id === tool[1]);
    if (contract) return [contract];
  }
  throw new Error(`Unknown configuration reference selection on ${page}: ${selection}`);
}

const code = (value) => `\`${value}\``;
const bounds = (groups) => groups.map((group) => group.map(code).join(' and ') || 'No bound').join(' or ');

function formatChecksTable(page, tag) {
  const product = tag.match(/^<ConfigurationFormatChecks\s+product\s*=\s*(["'])([\w-]+)\1\s*\/>$/)?.[2];
  const expectedPage = `reference/${product}-configuration`;
  if (!product || page !== expectedPage) {
    throw new Error(`Invalid configuration format product on ${page}`);
  }
  const rows = configurationFormatChecks(product).map(({ title, files, check }) => [
    [title, ...files.map(code)].join('\n'),
    check ? code(check) : 'None',
  ]);
  return markdownTable({ columns: ['Format and files', 'Check command'], rows });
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
  const configuration = ['reference/evidence-configuration', 'reference/breg-configuration', 'reference/flow-configuration'].includes(page);
  if (page === 'reference/flow-configuration') {
    body = body.replace(/^import ConfigurationFormatChecks from '[^']+';\r?\n/m, '');
  }
  const parts = configuration ? /([ \t]*<Configuration(?:Reference|FormatChecks)\b[\s\S]*?\/>|.*(?:\r?\n|$))/ : /(.*(?:\r?\n|$))/;
  let fence;
  return body.split(parts).map((line) => {
    const marker = line.match(/^\s*(`{3,}|~{3,})/);
    if (marker) {
      if (!fence) fence = marker[1];
      else if (marker[1][0] === fence[0] && marker[1].length >= fence.length) fence = undefined;
      return line;
    }
    if (fence) return line;
    if (configuration && line.trimStart().startsWith('<Configuration')) {
      const tag = line.trim();
      if (tag.startsWith('<ConfigurationFormatChecks')) return formatChecksTable(page, tag);
      if (page !== 'reference/flow-configuration' && tag.startsWith('<ConfigurationReference')) {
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
      return markdownTable(table);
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

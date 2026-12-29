// Parts of a key reference that is too long to read in one request. Web tools
// for AI agents cut a page at about 100,000 characters. The parts exist as
// Markdown only. They are cut from the Markdown of the page, so they cannot say
// anything else than the page does.

/** Size of the tables or sections in one part. Its heading comes on top. */
const PART_CHARACTERS = 50_000;

/** A key table with its heading, as reference-tables.mjs writes it for one file. */
const FILE_SECTION = /^## `([^`\n]+)`\n\n(.+)\n\n(\| Key path \|.*\n\| --- .*)\n((?:\|.*(?:\n|$))+)/gm;

/**
 * @typedef {{ id: string, title: string, description: string, body: string }} Part
 * @typedef {{ name: string, items: string[] }} Group
 */

/** @param {string[]} items */
const length = (items) => items.reduce((total, item) => total + item.length + 1, 0);

/**
 * Take the longest groups out until the others fit into one part.
 *
 * @param {string[]} items
 * @param {(item: string) => string} nameOf an item without a name stays
 * @returns {{ taken: Group[], rest: string[], names: string[] }}
 */
function takeLongest(items, nameOf) {
  const groups = [...Map.groupBy(items, nameOf)].map(([name, own]) => ({ name, items: own }));
  const taken = new Set();
  let size = length(items);
  for (const group of groups.filter(({ name }) => name).sort((a, b) => length(b.items) - length(a.items))) {
    if (size <= PART_CHARACTERS) break;
    size -= length(group.items);
    taken.add(group.name);
  }
  return {
    taken: groups.filter(({ name }) => taken.has(name)),
    rest: items.filter((item) => !taken.has(nameOf(item))),
    names: groups.map(({ name }) => name).filter((name) => name && !taken.has(name)),
  };
}

/** Names in a key path, without the marks for map keys and array items. @param {string} row */
const keyNames = (row) => (row.match(/^\| `([^`]+)`/)?.[1] ?? '')
  .split('.')
  .map((name) => name.replace(/[*[\]]+$/, ''))
  .filter(Boolean);

/**
 * @param {string[]} rows
 * @param {string[]} path the key all rows are below, empty for the whole file
 * @param {(path: string[], names: string[], others: string[], rows: string[]) => Part} toPart
 * @returns {Part[]}
 */
function splitRows(rows, path, toPart) {
  const { taken, rest, names } = takeLongest(rows, (row) => keyNames(row)[path.length] ?? '');
  return [
    ...taken.flatMap(({ name, items }) => splitRows(items, [...path, name], toPart)),
    ...(rest.length ? [toPart(path, names, taken.map(({ name }) => name), rest)] : []),
  ];
}

/**
 * The last part of a path names a file, unless another file on the page has the
 * same name or the name is a placeholder.
 *
 * @param {string} path @param {string[]} paths of all files on the page
 */
function fileName(path, paths) {
  const name = path.split('/').pop();
  return name.includes('<') || paths.filter((other) => other.split('/').pop() === name).length > 1 ? path : name;
}

/** @param {{ id: string, title: string, body: string }} page @returns {Part[]} */
export function referenceParts({ id, title, body }) {
  /** @type {Part[]} */
  const parts = [];
  const paths = [...body.matchAll(FILE_SECTION)].map(([, path]) => path);
  const text = body.replace(FILE_SECTION, (_section, path, source, head, table) => {
    const file = fileName(path, paths);
    parts.push(...splitRows(table.trimEnd().split('\n'), [], (keys, names, others, rows) => {
      const key = keys.join('.');
      const summary = `Keys of ${key ? `${key} in ` : ''}${file}${names.length ? `: ${names.join(', ')}` : ''}.`;
      return {
        id: `${id}/${[file, ...keys].join('-').replace(/[^A-Za-z0-9]+/g, '-').replace(/^-/, '')}`,
        title: `${file}: ${key || (others.length ? 'other keys' : 'all keys')}`,
        description: others.length ? `${summary} Other parts: ${others.join(', ')}.` : summary,
        body: `Part of the [${title}](../${id.split('/').pop()}.md). See also [how to read the tables](./notes.md).\n\n${source}\n\n${head}\n${rows.join('\n')}`,
      };
    }));
    return '';
  });
  const { taken, rest } = takeLongest(text.split(/^(?=## )/m), (section) => section.match(/^## (.+)/)?.[1] ?? '');
  for (const { name, items } of [...taken, { name: 'Notes', items: rest }]) {
    const headings = items.join('').match(/^##+ .+$/gm) ?? [];
    parts.push({
      id: `${id}/${name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
      title: `${title}: ${name}`,
      description: `${headings.map((heading) => heading.replace(/^#+ /, '')).join(', ')}.`,
      body: items.join(''),
    });
  }
  return parts;
}

/** @param {string} body @param {Part[]} parts */
export function withPartList(body, parts) {
  const lines = parts.map(({ id, title, description }) => `- [${title}](./${id.split('/').pop()}.md): ${description}`);
  return `This page is long. If your tool cuts it, read the part you need:\n\n${lines.join('\n')}\n\n${body}`;
}

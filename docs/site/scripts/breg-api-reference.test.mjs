import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { parse } from 'yaml';

const read = (path) => readFileSync(new URL(path, import.meta.url), 'utf8');
const tables = parse(read('../src/data/breg-api.yaml'));
const page = read('../src/content/docs/reference/breg-api.mdx');

const table = (id) => tables.find((candidate) => candidate.id === id);

test('every ApiReferenceTable id used in the reference exists in breg-api.yaml', () => {
  const referenced = [...page.matchAll(/<ApiReferenceTable id="([^"]+)"/g)].map((match) => match[1]);
  assert.ok(referenced.length > 0);
  const ids = new Set(tables.map((table) => table.id));
  for (const id of referenced) {
    assert.ok(
      ids.has(id),
      `${id} is referenced by <ApiReferenceTable> in reference/breg-api.mdx but missing from breg-api.yaml`,
    );
  }
});

test('breg-api tables are rectangular with non-empty columns and rows', () => {
  assert.equal(new Set(tables.map((table) => table.id)).size, tables.length);
  for (const table of tables) {
    assert.ok(table.columns.length > 0, `${table.id} has no columns`);
    assert.ok(table.rows.length > 0, `${table.id} has no rows`);
    for (const row of table.rows) {
      assert.equal(row.length, table.columns.length, `${table.id} has a row whose cell count does not match its column count`);
    }
  }
});

test('routes include governed access-log, native Proposal attachment, and GIS surfaces with their gates', () => {
  const routes = table('routes');
  assert.ok(routes, 'breg-api.yaml has no routes table');
  const rows = new Map(routes.rows.map((row) => [row[0], row]));
  const expected = [
    ['`GET /v1/records/{route}/{record_id}/access-log`', ['declares `accessLog`', 'current subject']],
    ['`GET /v1/records/{route}/{record_id}/attachments/{slot_id}`', ['declares the slot in `attachments`', '`readableAttachments`']],
    ['`GET /v1/proposals/{proposal_id}/attachments/{slot_id}`', ['declares the slot', 'caller-authorized download']],
    ['`PATCH /v1/proposals/{proposal_id}/attachments/{slot_id}`', ['Draft Proposal', 'caller-authorized upload']],
    ['`DELETE /v1/proposals/{proposal_id}/attachments/{slot_id}`', ['Draft Proposal', 'caller-authorized removal']],
    ['`GET /v1/gis`', ['`listener.publicOrigin` is configured']],
    ['`GET /v1/gis/api`', ['`listener.publicOrigin` is configured', 'visible to the caller']],
    ['`GET /v1/gis/conformance`', ['`listener.publicOrigin` is configured']],
    ['`GET /v1/gis/collections`', ['`listener.publicOrigin` is configured', 'visible to the caller']],
    ['`GET /v1/gis/collections/{collection}`', ['`listener.publicOrigin` is configured', 'governed GIS collection']],
    ['`GET /v1/gis/collections/{collection}/items`', ['`listener.publicOrigin` is configured', 'governed GIS collection']],
  ];

  for (const [route, conditions] of expected) {
    const row = rows.get(route);
    assert.ok(row, `${route} is missing from the routes table`);
    for (const condition of conditions) {
      assert.ok(
        row[2].includes(condition),
        `${route} must document its availability condition: ${condition}`,
      );
    }
  }
});

test('the mandate check documents the service permission and both answers for one actor and party', () => {
  const row = table('routes').rows.find(([route]) => route === '`POST /v1/mandate-checks`');
  assert.ok(row, 'POST /v1/mandate-checks is missing from the routes table');
  assert.equal(row[1], '`mandate-checks.check`');
  assert.match(row[2], /service token/i);
  assert.match(row[2], /`mandateSource`.*`permissions\.mandateChecks`/);
  assert.match(row[3], /`200`.*`outcome: allowed`.*`mandate`/);
  assert.match(row[3], /actor and party/);
  assert.match(row[3], /`outcome: refused` alone.*`service-stated`/);
});

test('the acting-for header is inapplicable to mandate checks', () => {
  const row = table('problem-codes').rows.find(([code]) => code === '`request.acting-for-not-applicable`');
  assert.match(row[2], /`POST \/v1\/mandate-checks`/);
});

test('a database or audit failure can make a mandate check unavailable', () => {
  const row = table('problem-codes').rows.find(([code]) => code === '`service.unavailable`');
  assert.match(row[2], /database or audit failure.*mandate check/i);
});

test('breg-api.json is the generated output of breg-api.yaml', () => {
  assert.deepEqual(JSON.parse(read('../src/data/generated/breg-api.json')), tables);
});

test('the review-status route documents the applicant progress opt-in', () => {
  const row = table('routes').rows.find(
    ([route]) => route === '`GET /v1/proposals/{proposal_id}/review-status`',
  );
  assert.ok(row);
  assert.match(row[2], /`readableReviewProgress: true`/);
  assert.match(row[3], /`include=progress`/);
  assert.match(row[3], /`progressCode`/);
});

test('native Action and Proposal route families agree with the canonical generated OpenAPI', () => {
  const openapi = JSON.parse(read('../../../products/breg/generated/facility/generated/openapi.json'));
  const documented = new Set(table('routes').rows.map((row) => row[0]));
  for (const [path, item] of Object.entries(openapi.paths)) {
    if (!path.startsWith('/v1/actions/') && !path.startsWith('/v1/proposals')) continue;
    for (const method of Object.keys(item).filter((key) => ['get', 'post', 'patch', 'delete'].includes(key))) {
      let display = path.replace(/\/attachments\/[^/]+$/, '/attachments/{slot_id}');
      if (display.startsWith('/v1/actions/')) display = display.replace(/\/actions\/[^/]+/, '/actions/{action}');
      if (/\/proposals\/\{proposal_id\}\/(edit|submit|revise|rebase|retry|cancel|apply)$/.test(display)) {
        display = display.replace(/\/[^/]+$/, '/{transition}');
      }
      assert.ok(documented.has(`\`${method.toUpperCase()} ${display}\``), `${method} ${path} is undocumented`);
    }
  }
  assert.ok(!JSON.stringify(tables).includes('changeRequest'));
  assert.ok(!JSON.stringify(tables).includes('submit-request'));
  // A record slot is written only by an immediate Action create effect, so no
  // direct record route writes or removes a file.
  assert.ok(!table('routes').rows.some((row) => /^`(POST|PATCH|PUT|DELETE) \/v1\/records.*attachments/.test(row[0])));
});

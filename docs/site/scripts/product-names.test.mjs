import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { parse } from 'yaml';
import { productRoutes, selectedDocset } from '../src/lib/docset-products.mjs';

const read = (file) => readFileSync(new URL('../' + file, import.meta.url), 'utf8');
const manifest = parse(read('src/data/docsets.yaml'));
const latest = selectedDocset(manifest, {});
const previous = selectedDocset(manifest, { DOCS_DOCSET: 'v0.62.0' });

test('current product pages move together and the previous release keeps its roster', () => {
  for (const [former, current, count] of [
    ['registry-scheduling', 'registry-booking', 8],
    ['registry-messaging', 'registry-notifications', 7],
    ['registry-render', 'registry-document-generation', 6],
  ]) {
    assert.ok(previous.products[former]);
    assert.equal(previous.products[current], undefined);
    assert.ok(latest.products[current], current);
    assert.equal(latest.products[former], undefined);
    assert.equal(productRoutes(current).length, count);
    for (const route of productRoutes(current)) {
      const source = read('src/content/docs' + route.slice(0, -1) + '.mdx');
      assert.doesNotMatch(source, /Registry (?:Scheduling|Messaging|Render)\b|Evidence Gateway/);
    }
  }
});

test('the product picker explains independent publication and lookup', () => {
  const page = read('src/content/docs/index.mdx');
  assert.match(page, /## Publication and Discovery/);
  assert.match(page, /Registry Manifest.*toolkit/);
  assert.match(page, /Registry Discovery.*building block/);
  assert.match(page, /without (?:Registry )?Manifest/);
  assert.match(page, /without (?:Registry )?Discovery/);
});

test('saved HTML, Markdown, CLI and API operation links stay in the selected docset', async () => {
  const { productNameRedirects } = await import('../src/lib/product-name-redirects.mjs');
  const mounted = (path) => '/dev' + path;
  assert.deepEqual(productNameRedirects(previous, mounted), {});
  const redirects = productNameRedirects(latest, mounted);
  for (const [before, after] of [
    ['/start/scheduling/', '/start/booking/'],
    ['/tutorials/first-render-document.md', '/tutorials/first-document-generation/'],
    ['/reference/cli/messagingctl/messages/settle.md', '/reference/cli/notificationsctl/messages/settle/'],
    ['/configure/breg-mcp/', '/configure/citizen-chat-assistant/'],
    ['/reference/cli/breg-mcp/serve.md', '/configure/citizen-chat-assistant/'],
    ['/reference/cli/breg-review/check/', '/reference/cli/confirmation/check/'],
    ['/reference/cli/bregctl/review/serve/', '/reference/cli/bregctl/confirmation/serve/'],
    ['/reference/apis/scheduling/operations/describescheduling/', '/reference/apis/booking/operations/describebooking/'],
    ['/reference/apis/render/operations/postv1renderbytype/', '/reference/apis/document-generation/operations/postv1renderbytype/'],
    ['/reference/apis/messaging/operations/submitmessage/', '/reference/apis/notifications/operations/submitmessage/'],
  ]) assert.equal(redirects[before], mounted(after));
  for (const [route, target] of Object.entries(redirects)) {
    assert.ok(target.startsWith('/dev/'), route);
    assert.equal(redirects[target.slice(4)], undefined, route);
    assert.ok(!route.startsWith('/v1/'), route);
  }
});

test('saved section links still find their destination after a heading changes', () => {
  for (const [page, anchors] of [
    ['operate/advanced/back-up-and-restore', ['registry-messaging-state', 'restore-registry-messaging']],
    ['operate/advanced/upgrade-and-retire', ['retire-messaging', 'retire-scheduling']],
    ['reference/client-api', ['registry-messaging', 'messaging-operations', 'registry-scheduling']],
    ['reference/errors', ['discovery-and-render']],
    ['reference/booking-task-grants', ['claim-set-and-scheduling-bounds', 'scheduling-bounds']],
    ['security/booking', [
      'scheduling-res-01-a-self-booked-appointment-is-readable-by-id-within-the-granted-service-and-location',
      'scheduling-def-04-the-channel-is-not-bound-to-the-verified-caller',
      'scheduling-def-05-no-database-backstop-under-the-duplicate-key-guard',
      'scheduling-def-06-retention-of-committed-scheduling-data',
    ]],
    ['tutorials/first-document-generation', ['install-registry-render']],
    ['tutorials/first-booking', ['install-schedulingctl']],
  ]) {
    const source = read('src/content/docs/' + page + '.mdx');
    for (const id of anchors) {
      assert.equal(source.split('<a id="' + id + '"></a>').length, 2, page + '#' + id);
    }
  }
});

test('the rules table points to the owning project schema and command names', () => {
  const table = read('src/content/docs/explanation/where-each-rule-lives.mdx');
  assert.ok(table.includes('products/document-generation/schemas/project.schema.json'));
  assert.ok(table.includes('notificationsctl generate templates'));
  assert.ok(table.includes('bookingctl explain'));
});

test('rollback distinguishes current services from a versioned recovery procedure', () => {
  const guide = read('src/content/docs/operate/advanced/upgrade-and-retire.mdx');
  const rollback = guide.split('## Roll back\n')[1].split('## Retire a deployment')[0];
  assert.match(rollback, /For Notifications, a restored queue/);
  assert.match(rollback, /For Booking, rebook missing appointments/);
  assert.match(rollback, /v0\.60\.0.*Scheduling and Document Store/);
});

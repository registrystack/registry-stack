import assert from 'node:assert/strict';
import { access, readFile } from 'node:fs/promises';
import { productRoutes } from '../src/lib/docset-products.mjs';
import { coordinatorRetirementRedirects } from '../src/lib/coordinator-retirement-redirects.mjs';
import test from 'node:test';

const page = new URL('../src/content/docs/start/flow.mdx', import.meta.url);
const starter = new URL('../../../products/flow/starters/permit/', import.meta.url);
const permit = new URL('../../../products/flow/examples/permit/', import.meta.url);

test('the repository points new service authors to a runnable Flow example', async () => {
  const root = new URL('../../../', import.meta.url);
  const readme = await readFile(new URL('README.md', root), 'utf8');
  assert.ok(!readme.includes('/dev/start/coordinator/'), 'retired Coordinator overview');
  assert.ok(readme.includes('(products/flow/owner-exports.md)'));
  await access(new URL('products/flow/owner-exports.md', root));
});

test('links from retired procedures lead to the archived operating instructions', async () => {
  const guide = await readFile(page, 'utf8');
  const links = coordinatorRetirementRedirects({ products: { 'registry-flow': {} } }, (route) => route);
  for (const route of productRoutes('registry-coordinator')) {
    const slug = route.slice(1, -1);
    await assert.rejects(access(new URL('../src/content/docs/' + slug + '.mdx', import.meta.url)), { code: 'ENOENT' });
    for (const address of [route, '/' + slug + '.md']) {
      assert.equal(links[address], '/start/flow/#existing-coordinator-cases');
    }
  }
  assert.match(guide, /^## Existing Coordinator cases$/m);
  assert.match(guide, /open runs/);
});

test('both upgrade entry points flag Coordinator dependencies before downtime', async () => {
  const guide = await readFile(new URL('../operate/advanced/upgrade-and-retire.mdx', page), 'utf8');
  const intro = guide.split('\n## ')[0];
  const order = guide.split('## Upgrade in this order')[1].split('\n1. ')[0];
  for (const entry of [intro, order]) {
    assert.match(entry, /fresh installation/i);
    assert.match(entry, /no supported upgrade/i);
    assert.match(entry, /v0\.63\.0.*Coordinator.*#protect-open-coordinator-cases-before-upgrading/);
  }
  assert.match(order, /shared configuration/);
  const warning = guide.split('## Protect open Coordinator cases before upgrading')[1].split('\n## ')[0];
  for (const dependency of ['signed-coordinator-event', 'callers.coordinator', 'registry-compact',
    'v0.63.0.md#registry-coordinator-retirement']) assert.ok(warning.includes(dependency), dependency);
  const formats = guide.split('## Move to stable format identifiers')[1].split('\n## ')[0];
  assert.doesNotMatch(formats, /coordinatorctl|#replace-the-coordinator-database/);
});

test('managed installations can verify the handoff without a separate flow executable', async () => {
  const guide = await readFile(new URL('../operate/flow.mdx', page), 'utf8');
  const handoff = guide.split('## Verify the handoff')[1].split('## Build')[0];
  assert.ok(handoff.includes('rstack flow verify "$D/package" --digest "$APPROVED"'));
});

test('operators can find the v0.63 Flow preview and both hosts', async () => {
  const launcher = await readFile(new URL('../../../crates/registry-rstack/README.md', import.meta.url), 'utf8');
  const overview = await readFile(new URL('../operate/index.mdx', page), 'utf8');
  assert.ok(launcher.includes('rstack install flow'));
  assert.ok(overview.includes('./flow/#deploy-a-reviewed-package'));
  for (const guide of [launcher, overview, await readFile(page, 'utf8')]) {
    assert.match(guide, /v0\.63\.0/);
    assert.match(guide, /preview/i);
    assert.match(guide, /flow-host/);
    assert.match(guide, /flow-runtime/);
  }
});

test('operators can take a checked package to a separate host without reusing the demo ledger', async () => {
  const guide = await readFile(new URL('../operate/flow.mdx', page), 'utf8');
  const rollout = guide.split('## Deploy a reviewed package')[1]?.split('\n## ')[0];
  assert.ok(rollout);
  assert.doesNotMatch(rollout, /--posture development/);
  assert.match(rollout, /fresh (PostgreSQL )?database/);
  assert.match(rollout, /PostgreSQL 17 or later/);
  assert.match(rollout, /`apply` and `serve`.*same persistent audit/);
  assert.match(rollout, /operator-controlled-upstream/);
  assert.match(rollout, /runtimeUrlRef/);
  assert.match(rollout, /migrationUrlRef/);
  const runtime = await readFile(new URL('../../../crates/registry-flow/README.md', import.meta.url), 'utf8');
  const setup = runtime.split('## Prepare a production database')[1].split('\n## ')[0];
  assert.match(setup, /GRANT CONNECT ON DATABASE flow_db TO flow_owner, flow_worker;/);
  assert.match(setup, /GRANT CREATE ON DATABASE flow_db TO flow_owner;/);
  assert.match(setup, /PostgreSQL 17 or later/);
  const rollback = runtime.split('### If the upgrade fails')[1]?.split('\n## ')[0];
  assert.ok(rollback);
  assert.match(rollback, /migration login/);
  assert.match(rollback, /previous.*image digests/);
  const backup = runtime.split('## Backup and recovery')[1].split('\n## ')[0];
  assert.match(backup, /migration login/);
  assert.match(backup, /--no-acl/);
  assert.doesNotMatch(setup, /GRANT CREATE[^;]*flow_worker/);
  assert.match(rollout, /rstack flow runtime --posture production --runtime "\$RUNTIME" check/);
  const commands = [...rollout.matchAll(/^rstack flow host .*?\s(check|migrate|plan|apply|serve)\b/gm)];
  assert.deepEqual(commands.map((match) => match[1]), ['check', 'migrate', 'plan', 'apply', 'serve']);
  assert.match(rollout, /--approved-plan/);
  assert.match(rollout, /inventory\.incompatible/);
  assert.match(rollout, /restore/i);
});

test('operators can tell when a cancellation has taken effect', async () => {
  const guide = await readFile(new URL('../operate/flow.mdx', page), 'utf8');
  const recovery = guide.split('## Recover a run')[1].split('\n## ')[0];
  assert.match(recovery, /cancel.*terminal receipt/i);
  assert.match(recovery, /blocked.*reconcile/i);
});

test('operators check the document grant separately from an addressed message', async () => {
  const guide = await readFile(new URL('../operate/flow.mdx', page), 'utf8');
  const notices = guide.split('### Check a document notice')[1].split('\n### ')[0];
  assert.match(notices, /address.*does not check.*grant/i);
  assert.match(notices, /delivered-access-inactive.*both.*delivery.*access/i);
});

test('existing cases stay on the original installation', async () => {
  const pageText = await readFile(page, 'utf8');
  const guide = pageText.split('## Existing Coordinator cases')[1];
  assert.match(guide, /no supported migration/i);
  assert.match(guide, /v\/0\.62\.0\/operate\/coordinator\//);
  assert.doesNotMatch(pageText, /cutover|stop new submissions|changing any routing/i);
  const operations = await readFile(new URL('../operate/flow.mdx', page), 'utf8');
  assert.ok(operations.includes('delivered-access-inactive'));
  assert.match(operations, /1\.0\.0.*open/);
  assert.match(operations, /2\.0\.0.*open or ended/);
  const redirects = coordinatorRetirementRedirects({ products: { 'registry-flow': {} } }, (url) => '/dev' + url);
  for (const url of ['/reference/apis/registry-coordinator/', '/reference/apis/coordinator/operations/startrun/',
    '/reference/cli/coordinatorctl/status/', '/operate/coordinator.md']) {
    assert.equal(redirects[url], '/dev/start/flow/#existing-coordinator-cases');
  }
});

test('the repair restores the unique approval mapping in the permit starter', async () => {
  const guide = await readFile(page, 'utf8');
  const source = await readFile(new URL('processes/issue.bpmn', starter), 'utf8');
  const edits = [...guide.matchAll(/^```xml\n(.+)\n```$/gm)].map(([, line]) => line.trim());
  const [broken, repair] = edits;
  assert.equal(edits.length, 2);
  assert.equal(source.split(repair).length, 2);
  assert.equal(source.includes(broken), false);
  assert.equal(broken, repair.replace('review.receipt', 'read.application'));
  assert.equal(source.replace(repair, broken).replace(broken, repair), source);
});

test('the permit outcomes match the examples readers run', async () => {
  const guide = await readFile(page, 'utf8');
  for (const name of ['approved', 'refused', 'missing', 'unlisted', 'conflict']) {
    const file = name + '.json';
    const example = JSON.parse(await readFile(new URL('examples/' + file, starter), 'utf8'));
    assert.ok(guide.includes('| `' + file + '` | `' + example.expect.end + '` |'), file);
  }
});

test('the second service reuses the same approval mapping and checks both decisions', async () => {
  const guide = await readFile(page, 'utf8');
  const renewal = new URL('../renewal/', permit);
  const process = await readFile(new URL('processes/service.bpmn', renewal), 'utf8');
  const approval = process.match(/<flow:input name="approval" [^>]+\/>/)[0];
  assert.ok(guide.includes(approval));
  assert.ok(guide.includes('flow test products/flow/examples/renewal'));
  for (const file of ['success.json', 'declined.json']) {
    const example = JSON.parse(await readFile(new URL('examples/' + file, renewal), 'utf8'));
    assert.ok(guide.split('\n').some((line) => line.includes(file) && line.includes(example.expect.end)), file);
  }
});

test('the licensing exercise keeps an office answer separate from authority to write', async () => {
  const guide = await readFile(new URL('../configure/flow.mdx', page), 'utf8');
  const instructions = await readFile(new URL('../../owner-exports.md', permit), 'utf8');
  assert.ok(guide.includes('../../operate/flow/'));
  assert.ok(instructions.includes('products/flow/integration/build.sh'));
  assert.ok(instructions.includes('hosted.py enquiry --bin-dir "$BIN" --candidate "$D" --expected-digest "$APPROVED"'));
  assert.ok(instructions.includes('hosted.py renewal --bin-dir "$BIN"'));
  for (const [service, file, writes] of [
    ['enquiry', 'success', false], ['enquiry', 'unavailable', false],
    ['renewal', 'success', true], ['renewal', 'declined', false],
  ]) {
    const source = new URL('../' + service + '/examples/' + file + '.json', permit);
    const { apiVersion, events, expect } = JSON.parse(await readFile(source, 'utf8'));
    assert.equal(apiVersion, 'id.registrystack.org/formats/flow/example/v1alpha2');
    assert.deepEqual(events.map(({ step }) => step), expect.calls.map(({ step }) => step));
    assert.ok(instructions.includes('`' + expect.end + '`'), file);
    const operations = expect.calls.map(({ operation }) => operation);
    assert.deepEqual(operations, [
      'register.read', service === 'enquiry' ? 'offices.ask' : 'offices.review',
      ...(writes ? ['register.action'] : []),
    ]);
    for (const operation of operations) assert.ok(guide.includes(operation) || instructions.includes(operation));
  }
});

test('the local permit exercise makes both operator checks available in a fresh shell', async () => {
  const readme = await readFile(new URL('../../README.md', permit), 'utf8');
  const exercise = readme.split('## Run a local permit decision')[1].split('## ')[0];
  assert.ok(exercise.includes('scripts/install-local.sh --only flow --profile dev --install-dir "$FLOW_BIN"'));
  for (const command of ['flow-runtime', 'flow-host']) assert.ok(exercise.includes(command));
  assert.ok(exercise.includes('export PATH="$FLOW_BIN:$PATH"'));
  const ownerDir = '"${CARGO_TARGET_DIR:-$PWD/target}/debug"';
  assert.ok(exercise.includes('--bin-dir ' + ownerDir));
  const followUp = readme.split('## Exercise installed owners')[1].split('## ')[0];
  assert.ok(followUp.includes('owners=' + ownerDir), 'reuse the permit exercise’s Cargo target');
  assert.ok(followUp.includes('--bin-dir "$owners"'));
});

test('a reader can follow a renewal from the first example to an installed check', async () => {
  const guide = await readFile(page, 'utf8');
  const author = await readFile(new URL('../configure/flow.mdx', page), 'utf8');
  const operator = await readFile(new URL('../operate/flow.mdx', page), 'utf8');
  const reference = await readFile(new URL('../reference/flow-configuration.mdx', page), 'utf8');
  const limits = await readFile(new URL('../security/flow.mdx', page), 'utf8');
  assert.ok(guide.includes('../../configure/flow/'));
  assert.ok(author.includes('../../reference/flow-configuration/'));
  assert.ok(operator.includes('../../security/flow/'));
  assert.ok(limits.includes('../../operate/flow/'));
  const process = await readFile(new URL('../renewal/processes/service.bpmn', permit), 'utf8');
  const review = process.split('<userTask id="review">')[1].split('</userTask>')[0];
  const action = process.split('<serviceTask id="renew">')[1].split('</serviceTask>')[0];
  const date = review.match(/<flow:input name="newExpiry" [^>]+\/>/)[0];
  assert.ok(action.includes(date), 'the officer and register get the same proposed date');
  for (const mapping of [date, action.match(/<flow:input name="approval" [^>]+\/>/)[0]]) {
    assert.ok(author.includes(mapping), mapping);
  }
  for (const op of ['register.read', 'offices.ask', 'offices.review', 'register.action']) {
    assert.ok(reference.includes(op), op);
  }
});

test('the local runner checks the copy the reader reviewed, including its refusal route', async () => {
  const author = await readFile(new URL('../configure/flow.mdx', page), 'utf8');
  const operator = await readFile(new URL('../operate/flow.mdx', page), 'utf8');
  const project = new URL('../renewal/', permit);
  for (const [source, target] of [
    ['owners/licensing', 'owners'], ['mappings/renewal', 'mappings'], ['examples/renewal', 'project'],
  ]) {
    await access(new URL('../../' + source, permit));
    assert.ok(author.includes('cp -R products/flow/' + source + ' "$D/' + target + '"'));
  }
  for (const [source, target] of [['owners/licensing', 'owners'], ['mappings/renewal', 'mappings']]) {
    const check = 'diff -qr products/flow/' + source + ' "$D/' + target + '"';
    assert.ok(operator.includes(check) && operator.indexOf(check) < operator.indexOf('hosted.py renewal'), check);
  }
  const process = await readFile(new URL('processes/service.bpmn', project), 'utf8');
  const declined = JSON.parse(await readFile(new URL('examples/declined.json', project), 'utf8'));
  const previous = declined.expect.end;
  assert.equal(process.split('"' + previous + '"').length - 1, 2);
  const next = author.match(/Expected (\w+), received (\w+)/);
  assert.equal(next[1], previous);
  assert.ok(operator.includes(next[2]));
  assert.ok(author.includes('flow review "$D/project" --against products/flow/examples/renewal'));
  assert.ok(operator.includes('flow verify "$D/package" --digest "$APPROVED"'));
  assert.ok(operator.includes('hosted.py renewal --bin-dir "$BIN" --candidate "$D" --expected-digest "$APPROVED"'));
});

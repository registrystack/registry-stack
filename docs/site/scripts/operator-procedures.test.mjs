import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

function guide(name) {
  return readFileSync(new URL(`../src/content/docs/operate/${name}.mdx`, import.meta.url), 'utf8');
}

function shellBlocks(page) {
  return [...page.matchAll(/^```(?:sh|bash).*\n([\s\S]*?)^```$/gmu)];
}

test('Booking warns before replacing the supply records', () => {
  const page = guide('booking');
  const apply = page.indexOf('\nbookingctl records apply ');
  assert.ok(apply > 0);
  assert.match(page.slice(page.lastIndexOf('\n## ', apply), apply), /:::danger/u);
});

test('operators can archive both audit files and read each schema on a fresh install', () => {
  const backup = guide('advanced/back-up-and-restore').split('### Audit files')[1]?.split('\n## ')[0];
  assert.ok(backup, 'missing audit backup instructions');
  assert.match(backup, /sealed segments?/u);
  assert.match(backup, /live audit directory/u);
  for (const [product, suffix, schemas] of [
    ['booking', 'schedulingctl', ['booking-activation-audit/v1', 'registry-booking-audit/v1']],
    ['notifications', 'messagingctl', ['registry-notifications-audit/v1']],
  ]) {
    const reference = guide(`../reference/${product}-configuration`);
    const pages = [backup, reference];
    if (product === 'notifications') pages.push(guide('notifications'));
    for (const page of pages) {
      for (const file of ['audit.ndjson', `audit.${suffix}.ndjson`]) {
        assert.ok(page.includes(file), `missing ${product} audit file ${file}`);
      }
      assert.ok(!page.includes(`audit.${product}ctl.ndjson`), `wrong ${product} operator file`);
    }
    for (const term of [...schemas, 'stderr', 'audit.retentionDays', 'sealed segments']) {
      assert.ok(reference.includes(term), `missing ${product} audit detail ${term}`);
    }
  }
});

test('Messaging backups go to the matching release before the Notifications commands', () => {
  const page = guide('advanced/back-up-and-restore');
  const restore = page.split('## Restore Registry Notifications')[1]?.split('\n## ')[0];
  assert.ok(restore);
  const archive = restore.indexOf('/v/0.62.0/operate/advanced/back-up-and-restore/#restore-registry-messaging');
  const command = restore.indexOf('notificationsctl messages park-restored');
  assert.ok(archive >= 0 && archive < command);
  assert.match(restore.slice(0, command), /rejects the old Messaging runtime file/u);
});

test('Notifications reuses editable source and validates a fresh installation', () => {
  const readme = readFileSync(new URL('../../../products/notifications/README.md', import.meta.url), 'utf8');
  assert.ok(!readme.includes('## Upgrade an existing installation'));
  const section = readme.split('## Reuse an authored project')[1]?.split('\n## ')[0];
  assert.ok(section);
  for (const term of [
    'notifications.yaml', 'NotificationsProject', 'NotificationsProvider', 'NotificationsTemplate',
    'NotificationsRuntimeConfig', 'requiredScopes', 'package.expectedDigest', 'audit.messagingctl.ndjson',
    'notificationsctl check --package', 'notificationsctl check --runtime-config',
    'notificationsctl --format json plan', 'notificationsctl apply', 'notificationsctl --format json status',
    'active.packageDigest', 'active.databaseId',
  ]) {
    assert.ok(section.includes(term), `missing ${term}`);
  }
});

test('Document Store recovery warns before selecting S3 keys for deletion', () => {
  const page = guide('documents');
  const keys = page.indexOf('documents/<scope>/<sha256>');
  assert.ok(keys > 0);
  assert.match(page.slice(page.lastIndexOf('\n## ', keys), keys), /:::danger/u);
});

test('Document Store operators can check either input separately before provisioning', () => {
  const setup = guide('documents').split('\ndocumentsctl provision ')[0];
  const combined = setup.match(/^documentsctl check (\S+) (--runtime-config \/\S+)$/mu);
  assert.ok(combined, 'check the project against the runtime file');
  const commands = setup.split(/[`\n]/u);
  for (const input of combined.slice(1)) {
    const command = `documentsctl check ${input}`;
    assert.ok(commands.includes(command), command);
  }
});

test('the Document Store plan shows the schema changes the operator must inspect', () => {
  const page = guide('documents');
  const plan = shellBlocks(page).find(([, code]) => /^documentsctl .*\bplan\b/mu.test(code));
  assert.ok(plan);
  assert.match(plan[1], /--format[= ]json\b/u);
  const review = page.slice(plan.index + plan[0].length).split('```sh')[0];
  assert.match(review, /`pendingSchemaVersions`/u);
});

test(`documents checks the same runtime file before provisioning and planning`, () => {
  const page = guide('documents');
  const commands = page.split('\n').filter((line) =>
    line.startsWith(`documentsctl `) && line.includes('--runtime-config'));
  const steps = ['check', 'provision', 'plan'].map((step) =>
    commands.findIndex((line) => line.split(' ').includes(step)));
  assert.ok(steps[0] >= 0 && steps[0] < steps[1] && steps[1] < steps[2], 'check, provision, then plan');
  const paths = steps.map((step) => commands[step].match(/--runtime-config (\S+)/u)?.[1]);
  assert.match(paths[0], /^\//u);
  assert.equal(new Set(paths).size, 1);
});

test(`documents lets the operator inspect the plan and activation before starting`, () => {
  const page = guide('documents');
  const blocks = shellBlocks(page).map(([, code]) => code.split('\n'));
  const command = (name) => blocks.findIndex((lines) =>
    lines.some((line) => line.startsWith(`documentsctl `) && line.split(' ').includes(name)));
  const plan = command('plan');
  const apply = command('apply');
  const status = command('status');
  const serve = blocks.findIndex((lines) =>
    lines.some((line) => line.startsWith(`documents --runtime-config`)));
  assert.ok(plan >= 0 && plan < apply && apply <= status && status < serve);
});

test('a single product can check and generate with the same saved identity facts', () => {
  const page = guide('advanced/generate-identity-configuration').replace(/\\\n\s*/gu, ' ');
  const check = page.match(/^rstack identity check (\S+) --facts (\S+)$/mu);
  const generate = page.match(/^rstack identity generate thunderid .+$/mu);
  assert.ok(check && generate && check.index < generate.index);
  assert.ok(generate[0].includes(`--deployment ${check[1]}`));
  assert.ok(generate[0].includes(`--facts ${check[2]}`));
  assert.equal(generate[0].match(/--facts /gu).length, 1);
});

test('the supporting services use private mounts and the native server arguments', () => {
  for (const [server, directory] of [
    ['registry-mcp', 'registry-mcp'],
    ['confirmation', 'confirmation'],
    ['evidence-oid4vci', 'registry-evidence-oid4vci'],
    ['evidence-oid4vp', 'registry-evidence-oid4vp'],
  ]) {
    const wallet = server.startsWith('evidence-');
    const page = guide('../configure/' + (wallet ? server : 'citizen-chat-assistant'));
    const command = wallet
      ? `${server} serve --runtime-config /etc/${directory}/runtime.yaml`
      : `${server} --runtime-config /etc/${directory}/runtime.yaml serve`;
    for (const required of ['registry-service-runtime', command, `/var/lib/${directory}`, '65532', '0700']) {
      assert.ok(page.includes(required), `${server} needs ${required}`);
    }
    assert.ok(!page.includes(`ghcr.io/registrystack/${server}`));
  }
});

test('operators can verify both shared images and isolate each server', () => {
  const page = guide('index');
  const section = page.split(/^## /mu).find((part) => part.includes('registry-service-runtime'));
  assert.ok(section, 'missing serving image choice');
  assert.match(section, /Stop if verification fails or the expected image is missing/u);
  assert.match(section, /VERIFY\.md#verify-release-identity-and-image-bindings/u);
  assert.match(section, /#one-serving-image-with-separate-processes/u);
  assert.match(section, /#generate-and-review-a-helm-service-bundle/u);
  assert.match(section, /--service-runtime-image.*--service-tools-image/u);
  assert.match(section, /one .* per container/u);
  assert.doesNotMatch(section, /without `--service-runtime-image`/u);
  for (const product of ['breg', 'casework']) {
    assert.match(guide(product), /\.\.\/#choose-a-serving-image/u);
  }
});

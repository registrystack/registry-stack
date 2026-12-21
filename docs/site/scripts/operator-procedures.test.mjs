import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

function guide(name) {
  return readFileSync(new URL(`../src/content/docs/operate/${name}.mdx`, import.meta.url), 'utf8');
}

function shellBlocks(page) {
  return [...page.matchAll(/^```(?:sh|bash).*\n([\s\S]*?)^```$/gmu)];
}

test('Coordinator retention lets the operator copy the preview without erasing data', () => {
  const page = guide('coordinator');
  const blocks = shellBlocks(page)
    .filter(([, code]) => /^coordinatorctl retain /mu.test(code));
  assert.equal(blocks.length, 2, 'preview and erasure need separate copy buttons');
  const [preview, apply] = blocks;
  assert.doesNotMatch(preview[1], /--apply/u);
  assert.match(apply[1], /--apply/u);
  const decision = page.slice(preview.index + preview[0].length, apply.index);
  assert.match(decision, /eligible/u);
  assert.match(decision, /:::danger/u);
  for (const flag of ['--before', '--limit', '--url', '--token-file']) {
    const argument = new RegExp(`${flag}\\s+(\\S+)`, 'u');
    assert.match(preview[1], argument);
    assert.equal(apply[1].match(argument)?.[1], preview[1].match(argument)[1], flag);
  }
});

test('Scheduling warns before replacing the supply records', () => {
  const page = guide('scheduling');
  const apply = page.indexOf('\nschedulingctl records apply ');
  assert.ok(apply > 0);
  assert.match(page.slice(page.lastIndexOf('\n## ', apply), apply), /:::danger/u);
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

test('Coordinator plan review names the fields that explain pending changes', () => {
  const apply = guide('coordinator').split('## Apply and start')[1];
  const plan = apply.split(' apply --operator-reference')[0];
  for (const key of ['workflows', 'schema.pending', 'runtimeRole', 'unattendedReasons']) {
    assert.ok(plan.includes(`\`${key}\``), key);
  }
});

for (const product of ['documents', 'coordinator']) {
  test(`${product} checks the same runtime file before provisioning and planning`, () => {
    const page = guide(product);
    const commands = page.split('\n').filter((line) =>
      line.startsWith(`${product}ctl `) && line.includes('--runtime-config'));
    const steps = ['check', 'provision', 'plan'].map((step) =>
      commands.findIndex((line) => line.split(' ').includes(step)));
    assert.ok(steps[0] >= 0 && steps[0] < steps[1] && steps[1] < steps[2], 'check, provision, then plan');
    const paths = steps.map((step) => commands[step].match(/--runtime-config (\S+)/u)?.[1]);
    assert.match(paths[0], /^\//u);
    assert.equal(new Set(paths).size, 1);
  });

  test(`${product} lets the operator inspect the plan and activation before starting`, () => {
    const page = guide(product);
    const blocks = shellBlocks(page).map(([, code]) => code.split('\n'));
    const command = (name) => blocks.findIndex((lines) =>
      lines.some((line) => line.startsWith(`${product}ctl `) && line.split(' ').includes(name)));
    const plan = command('plan');
    const apply = command('apply');
    const status = command(product === 'coordinator' ? 'deployment-status' : 'status');
    const serve = blocks.findIndex((lines) =>
      lines.some((line) => line.startsWith(`${product} --runtime-config`)));
    assert.ok(plan >= 0 && plan < apply && apply <= status && status < serve);
  });
}

test('a single product can check and generate with the same saved identity facts', () => {
  const page = guide('advanced/generate-identity-configuration').replace(/\\\n\s*/gu, ' ');
  const check = page.match(/^rstack identity check (\S+) --facts (\S+)$/mu);
  const generate = page.match(/^rstack identity generate thunderid .+$/mu);
  assert.ok(check && generate && check.index < generate.index);
  assert.ok(generate[0].includes(`--deployment ${check[1]}`));
  assert.ok(generate[0].includes(`--facts ${check[2]}`));
  assert.equal(generate[0].match(/--facts /gu).length, 1);
});

test('operators can verify the optional serving image and return to native images', () => {
  const page = guide('index');
  const section = page.split(/^## /mu).find((part) => part.includes('registry-service-runtime'));
  assert.ok(section, 'missing serving image choice');
  assert.match(section, /Stop if verification fails or the expected image is missing/u);
  assert.match(section, /VERIFY\.md#verify-release-identity-and-image-bindings/u);
  assert.match(section, /#one-serving-image-with-separate-processes/u);
  assert.match(section, /#generate-and-review-a-helm-service-bundle/u);
  assert.match(section, /without `--service-runtime-image`/u);
  for (const product of ['breg', 'casework']) {
    assert.match(guide(product), /\.\.\/#choose-a-serving-image/u);
  }
});

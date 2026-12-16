import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { parse } from 'yaml';
import { exampleFiles } from './generate-evidence-examples.mjs';
import { applyEdit } from './tutorial-runner/edit.mjs';
import { checkExcerpt } from './tutorial-runner/excerpt.mjs';
import { frontmatter } from './tutorial-runner/gate.mjs';
import { readJourney } from './tutorial-runner/page.mjs';

const tutorial = (slug) => readFileSync(new URL(`../src/content/docs/tutorials/${slug}.mdx`, import.meta.url), 'utf8');
const application = tutorial('request-evidence-from-an-application');
const { steps, errors } = readJourney(application);
const access = 'control-who-can-request-evidence';
const accessPage = tutorial(access);
const { steps: accessSteps, errors: accessErrors } = readJourney(accessPage);

test('local requests select a definition explicitly and ask keeps its short form', () => {
  const credential = readFileSync(new URL('../src/content/docs/configure/enable-sd-jwt-vc.mdx', import.meta.url), 'utf8');
  for (const [page, definitions] of [
    [accessPage, ['adult-status', 'residence-region']],
    [application, ['adult-status']],
    [credential, ['adult-status']],
  ]) {
    const requests = [...page.matchAll(/^rstack evidence request prepare (.+?) \\$/gm)];
    assert.deepEqual(requests.map(([, selector]) => selector), definitions.map((id) => '--definition ' + id));
  }
  assert.match(accessPage, /^rstack evidence ask residence-region --subject adult --as region-router$/m);
});

test('the first answer can be repeated without a separate register or caller credentials', () => {
  const { steps: journey, errors } = readJourney(tutorial('first-evidence-assertion'));
  assert.deepEqual(errors, []);
  const commands = journey.filter((step) => step.kind === 'run');
  assert.equal(commands[0].code, 'rstack evidence init age-check\ncd age-check\nrstack dev start');
  const startup = journey.filter((step) => step.runIndex === journey.indexOf(commands[0])).map((step) => step.text).join('\n');
  assert.ok(startup.includes('synthetic-register calls the source mock in mocks/source.yaml'));
  assert.ok(startup.includes('Asked adult-status about adult as caller: yes'));
  const { askOnStart } = parse(readFileSync(new URL('../../../products/evidence/examples/standalone/dev.yaml', import.meta.url), 'utf8'));
  const { definition, subject, as } = askOnStart;
  assert.ok(startup.includes(`Repeat it with rstack evidence ask ${definition} --subject ${subject} --as ${as}`));
  assert.equal(commands[1].code, `rstack evidence ask ${definition} --subject minor --as ${as}`);
  assert.equal(commands[2].exit, 1);
});

test('the development guide directs other values to a separate question after startup', () => {
  const guide = readFileSync(new URL('../src/content/docs/configure/run-a-project-with-rstack-dev.mdx', import.meta.url), 'utf8');
  const startup = guide.split('\n`askOnStart`')[1].split('\n\n')[0];
  assert.ok(startup.includes('one `yes` or `no` answer'));
  assert.ok(startup.includes('`rstack evidence ask`'));
  assert.ok(startup.includes(`(../../tutorials/${access}/#check-the-allowed-regions)`));
});

test('the deployment starts its protected source with the same token file as the target', () => {
  const { steps: journey, errors } = readJourney(tutorial('build-and-deploy-evidence-project'));
  assert.deepEqual(errors, []);
  const target = parse(readFileSync(new URL('../../../products/evidence/examples/standalone/local-target.yaml', import.meta.url), 'utf8'));
  const [endpoint] = Object.values(target.connections['synthetic-register'].endpoints);
  const file = 'deploy-target/secrets/' + endpoint.authentication.tokenRef.slice('secret:file/'.length);
  const generated = journey.filter((step) => step.code?.includes('keygen token --output ' + file));
  assert.equal(generated.length, 1);
  const serve = journey.find((step) => step.background);
  assert.ok(journey.indexOf(generated[0]) < journey.indexOf(serve));
  assert.equal(serve.background, endpoint.origin + '/');
  assert.equal(serve.backgroundStatus, 401);
  assert.ok(serve.code.includes('rstack evidence source mock serve --config mocks/source.yaml'));
  assert.ok(serve.code.includes('--bearer-token-file ../' + file));
});

test('the two applications use values from the development run without parsing terminal reports', () => {
  assert.deepEqual(accessErrors, []);
  for (const [page, journey] of [[accessPage, accessSteps], [application, steps]]) {
    assert.equal(journey.find((step) => step.kind === 'run').cwd, 'age-check');
    assert.doesNotMatch(page, /\b(?:jq|awk|headers_for|run\.json)\b|--format json|\$\(/u);
    const age = journey.find((step) => step.captures?.[0].placeholder === '<age-headers>');
    assert.equal(age.captures[0].before, 'evidence headers ');
    assert.ok(journey[age.runIndex].code.endsWith('rstack dev token "<run-id>" --as age-checker'));
  }
  const start = accessSteps.findIndex((step) => step.code === 'rstack dev start .');
  assert.ok(start > 0);
  const summary = accessSteps.filter((step) => step.kind === 'capture' && step.runIndex === start)
    .flatMap((step) => step.captures.map(({ before, placeholder, after }) => before + placeholder + after));
  assert.deepEqual(summary, ['Run <run-id> ready', 'evidence <evidence-url>', 'Runtime config evidence <runtime-file>']);
  const region = accessSteps.find((step) => step.captures?.[0].placeholder === '<region-headers>');
  assert.equal(accessSteps[region.runIndex].code, 'rstack dev token "<run-id>" --as region-router');
  const ask = 'rstack evidence ask residence-region --subject adult --as ';
  const allowed = accessSteps.findIndex((step) => step.code === ask + 'region-router');
  const denied = accessSteps.findIndex((step) => step.code === ask + 'age-checker');
  const token = accessSteps.findIndex((step) => step.code?.startsWith('rstack dev token'));
  assert.ok(start < allowed && allowed < denied && denied < token, 'compare both grants before handling tokens');
  assert.equal(accessSteps[denied].exit, 1);

  // The direct HTTP check is a separate request. Never send a prepared nonce twice.
  const prepared = accessSteps.find((step) => step.code?.includes('request prepare --definition residence-region'));
  assert.ok(prepared.code.includes('--header "@<region-headers>"'));
  const sends = accessSteps.filter((step) => step.code?.includes('--input .evidence/requests/region-request/request.json'));
  assert.equal(sends.length, 1);
  assert.ok(sends[0].code.includes('--header "@<age-headers>"'));
});

test('the application comparison cites the adult mock for the verified region', () => {
  const comparison = accessPage.split('## Compare the two applications')[1].split('## ')[0];
  const file = 'products/evidence/examples/standalone/mocks/cases/people-adult.json';
  const { record } = JSON.parse(readFileSync(new URL('../../../' + file, import.meta.url), 'utf8'));
  assert.ok(comparison.includes(file + ', residence_region'));
  assert.ok(comparison.includes('`' + record.residence_region + '`'));
});

test('the application warns about the bearer copy before preparing the local request', () => {
  const command = steps.find((step) => step.code?.startsWith('rstack evidence request prepare'));
  const before = application.slice(0, application.indexOf(command.code));
  assert.match(before, /\.evidence\/requests\/age-checker\//u);
  assert.match(before, /authorization\.curl/u);
  assert.match(before, /bearer token/iu);
});

test('the local application reuses the age checker from the access tutorial', () => {
  assert.deepEqual(errors, []);
  assert.equal(frontmatter(application).tutorial_test.after, `tutorials/${access}`);
  const prerequisites = application.match(/<QuickstartMeta[\s\S]*?prerequisites=\{\[([\s\S]*?)\]\}/u)?.[1];
  assert.ok(prerequisites?.includes(`href: '/tutorials/${access}/'`));
  const edit = accessSteps.find((step) => step.path === 'dev.yaml');
  const starter = new URL('../../../products/evidence/examples/standalone/dev.yaml', import.meta.url);
  const plan = applyEdit(readFileSync(starter, 'utf8'), edit.before, edit.after);
  assert.equal(plan.error, undefined);
  assert.deepEqual(parse(plan.text).people['age-checker'].roles, ['age-checker-service']);
  const appended = (path) => parse(accessSteps.find((step) => step.path === path).text);
  assert.deepEqual(appended('service.yaml')['age-checker-service'].accessProfiles.evidence, ['age-checker-service']);
  const { grants } = appended('dev-authority.yaml')['age-checker-service'];
  assert.deepEqual(grants.map(({ definition, purpose }) => [definition, purpose]), [['adult-status', 'age-check']]);

  const commands = steps.filter((step) => step.kind === 'run').map((step) => step.code).join('\n');
  assert.ok(!steps.some((step) => step.kind === 'edit' || step.background));
  assert.doesNotMatch(commands, /dev start\b/u);
  assert.ok(commands.includes('--header "@<age-headers>"'));
  assert.ok(commands.includes('tar -xzf ../evidence-examples.tar.gz -C .. age-check-client'));
});

test('each local example in the download uses the native client shown on the page', () => {
  for (const [file, entry] of [
    ['age_check.py', 'from registry_client.evidence import'],
    ['age-check.mjs', "from '@registrystack/client-node'"],
    ['src/main.rs', 'use registry_evidence_client::'],
  ]) {
    const path = 'age-check-client/' + file;
    assert.ok(exampleFiles.includes(path), path);
    const source = readFileSync(new URL('../../../products/evidence/examples/' + path, import.meta.url), 'utf8');
    assert.ok(source.includes(entry), file);
    const excerpt = steps.find((step) => step.kind === 'excerpt' && step.path === file);
    assert.ok(excerpt, file);
    assert.equal(checkExcerpt(excerpt.format, excerpt.text, source), null, file);
    assert.ok(excerpt.text.includes('client.prepare(') && excerpt.text.includes('client.send(')
      && excerpt.text.includes('client.verify('), file);
  }
});

test('after the refusal the reader can continue with the same age checker in their application', () => {
  assert.ok(accessPage.includes('(../request-evidence-from-an-application/)'));
  const refusal = accessSteps.find((step) => step.code?.includes('region-by-age-checker.response'));
  assert.equal(refusal.exit, 1);
  assert.ok(refusal.code.includes('--header "@<age-headers>"'));
});

test('a returning reader can recover the Evidence URL and runtime file before request preparation', () => {
  const setup = application.split('rstack evidence request prepare')[0];
  assert.match(setup, /rstack dev status \.[\s\S]*rstack dev status <run-id>/);
});

test('each deployed age check rejects an unexpected value before interpreting the answer', () => {
  const deployed = application.split('rstack evidence client profile create')[1];
  assert.match(deployed, /isinstance\(answer\.value, bool\)[\s\S]*?raise /);
  assert.match(deployed, /typeof answer\.value !== ['"]boolean['"][\s\S]*?throw /);
  assert.match(deployed, /let PublicValue::Boolean\([\w]+\) = assertion\.value\(\)\? else/);
});

test('the deployed profile uses the token issuer and the approved provider keys', () => {
  const profile = steps.find((step) => step.code?.includes('rstack evidence client profile create'));
  assert.match(profile.code, /--client-assertion-audience \S+/u);
  const guide = readFileSync(new URL('../src/content/docs/configure/verify-an-evidence-answer.mdx', import.meta.url), 'utf8');
  const [, keys] = guide.match(/rstack evidence jwks\s+\\\s+--output (\S+)/u);
  assert.ok(profile.code.includes('--pinned-jwks ' + keys));
  assert.doesNotMatch(profile.code, /--local-loopback-discovery/u);
});

test('a region outside the allowed list fails the output check before the access exercise', () => {
  assert.equal(frontmatter(accessPage).tutorial_test.after, 'tutorials/first-evidence-assertion');
  const ask = accessSteps.findIndex((step) => step.code?.includes('ask residence-region --subject adult --as caller'));
  const fixture = accessSteps.findIndex((step) => step.code?.includes('--fixture fixtures/residence-region.yaml --explain'));
  const grants = accessSteps.findIndex((step) => step.path === 'dev-authority.yaml');
  assert.ok(ask >= 0 && ask < fixture && fixture < grants);
  const refusal = accessSteps.find((step) => step.runIndex === fixture);
  assert.match(refusal.text, /negative-outside-controlled-values[\s\S]*output-refused/u);
  const denied = accessSteps.find((step) => step.format === 'json' && step.kind === 'expect');
  assert.equal(JSON.parse(denied.text).code, 'evidence.denied');
  assert.equal(JSON.parse(denied.text).status, 403);
});

test('the application checks both the original decision and a changed payload after shutdown', () => {
  const offline = application.split('## Replay the decision offline')[1];
  assert.ok(offline.split('```sh')[0].includes('](#use-the-age-checker)'));
  const request = steps.findIndex((step) => step.code === 'python3 age_check.py "<evidence-url>" "<age-headers>"');
  const stop = steps.findIndex((step) => step.code?.split('\n').includes('rstack dev stop'));
  const replay = steps.findIndex((step) => step.code === 'python3 age_check.py replay');
  assert.ok(request >= 0 && request < stop && stop < replay);
  assert.equal(steps.find((step) => step.runIndex === request).text, 'VERIFIED adult=true');
  assert.equal(steps.find((step) => step.runIndex === replay).text, 'REPLAYED adult=true\nREFUSED signature');
  assert.ok(offline.includes('(#use-the-age-checker)'));
});

test('the starter can issue an SD-JWT VC and refuse a changed disclosure before switching to holder binding', () => {
  const page = readFileSync(new URL('../src/content/docs/configure/enable-sd-jwt-vc.mdx', import.meta.url), 'utf8');
  const { steps: journey, errors } = readJourney(page);
  assert.deepEqual(errors, []);
  assert.equal(frontmatter(page).tutorial_test.after, 'tutorials/first-evidence-assertion');
  const files = new Map();
  function applyChanges(edits) {
    for (const { path, before, after } of edits.filter((step) => step.kind === 'edit')) {
      const starter = new URL(`../../../products/evidence/examples/standalone/${path}`, import.meta.url);
      const result = applyEdit(files.get(path) ?? readFileSync(starter, 'utf8'), before, after);
      assert.equal(result.error, undefined, path);
      files.set(path, result.text);
    }
    const definition = parse(files.get('evidence.yaml')).assertionDefinitions['adult-status'];
    const grant = parse(files.get('dev-authority.yaml')).accessProfiles['standalone-service'].grants
      .find((entry) => entry.definition === 'adult-status');
    assert.deepEqual(grant.representations, definition.representations);
    assert.equal(grant.subjectBinding, definition.subjectBinding);
    return definition;
  }
  const start = journey.findIndex((step) => step.code === 'rstack dev start .');
  const check = journey.findIndex((step) => step.code?.includes('verify adult-status.sd-jwt-vc'));
  const tamper = journey.findIndex((step) => step.code?.includes('parts[1] ='));
  const refusal = journey.findIndex((step) => step.code?.includes('verify adult-status-tampered.sd-jwt-vc'));
  assert.ok(start >= 0 && start < check && check < tamper && tamper < refusal);
  const original = applyChanges(journey.slice(0, start));
  assert.deepEqual(original.representations, ['signed-jws', 'sd-jwt-vc']);
  assert.equal(original.subjectBinding, 'audience-scoped');
  assert.ok(journey.some((step) => step.runIndex === check && step.text === 'VERIFIED'));
  assert.equal(journey[refusal].exit, 1);
  assert.match(journey.find((step) => step.runIndex === refusal).text, /verification failed/u);
  const holder = applyChanges(journey.slice(refusal));
  assert.deepEqual(holder.representations, ['sd-jwt-vc']);
  assert.equal(holder.subjectBinding, 'holder-bound');
});

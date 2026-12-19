import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';

const siteRoot = resolve(fileURLToPath(new URL('..', import.meta.url)));
const repoRoot = resolve(siteRoot, '../..');

async function page(path) {
  return readFile(resolve(siteRoot, path), 'utf8');
}

// The Evidence tutorial gate replays the build page up to the production
// listener, and the Transit and Compose pages describe deployments this
// repository cannot replay: they need a real Vault or OpenBao, a deployment
// repository, and a target host. This file is therefore a drift check on the
// pages themselves, on the parts the gate cannot reach, and it is deliberately
// a small one.
//
// One test decides whether an assertion belongs here: if a page lost this, would
// an adopter be left less safe, with nothing else noticing? A token that reaches
// a command line or stays on disk, a private key that becomes exportable, a
// service that starts holding a provider token, a retired signing version that
// can still sign, a boundary between two services that quietly disappears.
// Those stay.
//
// Command spelling, directory layouts, placeholder names, page structure, and
// component usage do not. They are what a page says rather than what the
// deployment must be, and pinning them here only makes these pages harder to
// write. If you are adding an assertion because a page happens to contain a
// string, stop.
test('production Evidence tutorials keep their secret handling and signing boundaries explicit', async () => {
  const [build, transit, rotation, productionPolicy, stagingPolicy] = await Promise.all([
    page('src/content/docs/tutorials/build-and-deploy-evidence-project.mdx'),
    page('src/content/docs/tutorials/move-evidence-to-production-signing.mdx'),
    page('src/content/docs/tutorials/rotate-evidence-signing-keys.mdx'),
    readFile(
      resolve(
        repoRoot,
        'products/evidence/reference/deployment-targets/environments/production/transit/policies/evidence-signing.hcl',
      ),
      'utf8',
    ),
    readFile(
      resolve(
        repoRoot,
        'products/evidence/reference/deployment-targets/environments/staging/transit/policies/evidence-signing.hcl',
      ),
      'utf8',
    ),
  ]);

  // The access token goes into an owner-only file, never onto a command line or
  // into shell history.
  assert.match(build, /install -m 600 \/dev\/null "<owner-only-token-file>"/u);
  // The deployment procedure confirms the audit entries reached append-only
  // storage, the only place the log is tamper-evident.
  assert.match(build, /append-only audit store/u);
  // The provider keeps the private key: it cannot be exported, and it cannot be
  // backed up in the clear.
  assert.match(transit, /exportable=false/u);
  assert.match(transit, /allow_plaintext_backup=false/u);
  // OpenBao compares ACL parameter values by string. Keep the application
  // request, shipped policies, and documented overlap on that wire type.
  assert.match(productionPolicy, /"key_version"\s*=\s*\["12"\]/u);
  assert.match(stagingPolicy, /"key_version"\s*=\s*\["7"\]/u);
  assert.match(transit, /"key_version"\s*=\s*\["12"\]/u);
  assert.match(rotation, /"key_version"\s*=\s*\["12", "13"\]/u);
  // The proxy attaches the provider credential, so the service process never
  // holds one. The value carries the control: under "true" a client-supplied
  // token wins, and only "force" makes the proxy always override.
  assert.match(transit, /use_auto_auth_token\s*=\s*"force"/u);
  assert.match(transit, / receives no Vault or OpenBao token/u);
  // Rotation and revocation both depend on the floor that stops a retired
  // version from signing again.
  assert.match(rotation, /min_encryption_version/u);
});

test('the maintained Compose adapter keeps Evidence deployment inputs explicit', async () => {
  const [readme, compose, runtime] = await Promise.all([
    readFile(resolve(repoRoot, 'docker/compose/README.md'), 'utf8'),
    readFile(resolve(repoRoot, 'docker/compose/docker-compose.yaml'), 'utf8'),
    readFile(resolve(repoRoot, 'docker/compose/runtime.docker.yaml'), 'utf8'),
  ]);

  for (const name of [
    'EVIDENCE_CANDIDATE_DIR',
    'EVIDENCE_RUNTIME_FILE',
    'EVIDENCE_SECRET_ROOT',
    'EVIDENCE_TRANSIT_SOCKET_DIR',
    'EVIDENCE_IMAGE',
  ]) {
    assert.match(readme, new RegExp(`export ${name}=`, 'u'));
  }
  assert.match(compose, /EVIDENCE_CANDIDATE_DIR/u);
  assert.match(compose, /EVIDENCE_SECRET_ROOT/u);
  assert.match(compose, /EVIDENCE_TRANSIT_SOCKET_DIR/u);
  assert.match(compose, /user: "65532:65532"/u);
  assert.match(runtime, /type: transit/u);
  assert.match(runtime, /unixSocketPath: \/run\/registry-evidence\/transit-proxy\.sock/u);
  assert.doesNotMatch(runtime, /privateKeyRef/u);
});

test('the Compose tutorial runs the candidate the adapter mounts, under an activated authority', async () => {
  const [tutorial, compose, runtime] = await Promise.all([
    page('src/content/docs/tutorials/integrate-evidence-candidate-with-docker-compose.mdx'),
    readFile(resolve(repoRoot, 'docker/compose/docker-compose.yaml'), 'utf8'),
    readFile(resolve(repoRoot, 'docker/compose/runtime.docker.yaml'), 'utf8'),
  ]);

  // The approved bundle is mounted read-only where the runtime reads it. A page
  // that names another path sends the adopter to edit package.root or the mount
  // until the service starts, and away from the bundle that was approved.
  const mount = compose.match(
    /\$\{EVIDENCE_CANDIDATE_DIR[^}]*\}\/bundle:(\/etc\/registry-evidence\/bundle):ro/u,
  );
  assert.ok(mount, 'docker-compose.yaml mounts EVIDENCE_CANDIDATE_DIR read-only');
  const bundlePath = mount[1];
  assert.ok(runtime.includes(`\n  root: ${bundlePath}\n`), `runtime.docker.yaml reads ${bundlePath}`);
  assert.ok(tutorial.includes(`\`${bundlePath}\``), `the Compose tutorial names ${bundlePath}`);
  assert.match(tutorial, /export EVIDENCE_CANDIDATE_DIR='<candidate>'/u);
  // A packaged candidate serves only under the target authority activated for
  // it; without the step the page leaves the adopter no reviewed way to start.
  assert.match(
    tutorial,
    /docker compose -f compose\/docker-compose\.yaml run --rm authority-activate/u,
  );
  // The service runs as UID 65532 and refuses a runtime file its host author
  // still owns, so the page hands the finished file over before any container
  // reads it.
  const handover = tutorial.indexOf('sudo chown 65532:65532 "$EVIDENCE_RUNTIME_FILE"');
  assert.ok(handover >= 0, 'the Compose tutorial gives the runtime file to UID 65532');
  assert.ok(
    handover < tutorial.indexOf('run --rm authority-activate'),
    'the runtime file changes owner before the first container reads it',
  );
});

test('the Transit example binds the starter project, its source and a matching grant', async () => {
  const transit = await page('src/content/docs/tutorials/move-evidence-to-production-signing.mdx');
  const explain = transit.indexOf('rstack evidence target explain production/evidence/target.yaml age-check');
  assert.ok(explain >= 0 && explain < transit.indexOf('vault write transit/keys/'), 'check the grant before creating the key');
  const standalone = parse(await page('../../products/evidence/examples/standalone/evidence.yaml'));
  const production = '../../products/evidence/reference/deployment-targets/environments/production/evidence';
  const edits = [...transit.matchAll(/^```yaml title="([^"]+)"\n([\s\S]*?)\n```$/gmu)];
  async function applyEdits(name) {
    const original = parse(await page(`${production}/${name}`));
    const patch = edits.find(([, path]) => path.endsWith(name));
    assert.ok(patch, name);
    return { ...original, ...parse(patch[2]) };
  }
  const target = await applyEdits('target.yaml');
  const authority = await applyEdits(target.authority);
  assert.equal(target.project, standalone.project.id);
  assert.equal(authority.project, standalone.project.id);
  assert.equal(authority.target, target.id);
  for (const { connection } of Object.values(standalone.sources)) {
    assert.ok(target.connections[connection]?.endpoints.register);
  }
  const profiles = Object.values(authority.accessProfiles);
  assert.equal(profiles.length, 1);
  const [profile] = profiles;
  assert.equal(profile.grants.length, 1);
  const [grant] = profile.grants;
  assert.equal(grant.definition, 'adult-status');
  const definition = standalone.assertionDefinitions[grant.definition];
  assert.ok(definition.grantCeiling.authorities.includes(profile.authority));
  assert.ok(definition.grantCeiling.actorKinds.includes(profile.actorKind));
  assert.equal(grant.subjectBinding, definition.subjectBinding);
  assert.equal(grant.purpose, definition.purpose);
  assert.deepEqual(grant.representations, definition.representations);
  assert.ok(definition.subjects[0].selectors.includes(grant.subjects[0].lookup));
});

test('production activation and startup use the installed candidate and a stable authority store', async () => {
  const transit = await page('src/content/docs/tutorials/move-evidence-to-production-signing.mdx');
  const target = parse(await page('../../products/evidence/reference/deployment-targets/environments/production/evidence/target.yaml'));
  const packaging = transit.match(/^rstack evidence package .* --output "([^"]+)"$/mu);
  assert.ok(packaging);
  const candidate = packaging[1];
  const handoff = transit.slice(packaging.index);
  const commands = handoff.replaceAll(/\\\n\s*/gu, ' ').split('\n');
  const activate = commands.findIndex((line) => line.startsWith('rstack evidence runtime authority activate '));
  const doctor = commands.findIndex((line) => line.startsWith('rstack evidence doctor '));
  const serve = commands.findIndex((line) => line.startsWith('rstack evidence runtime serve '));
  assert.ok(activate >= 0 && activate < doctor && doctor < serve, 'activate before checking dependencies and serving');
  for (const step of [activate, doctor, serve]) {
    assert.ok(commands[step].includes(`--runtime-config "${candidate}/runtime.yaml"`), commands[step]);
  }
  assert.ok(commands[activate].includes(`--document "${candidate}/compiled-authority.yaml"`));
  const setup = commands.slice(0, activate).join('\n');
  assert.ok(setup.includes(target.package.root));
  assert.ok(setup.includes(target.secretProviders.file.root));
  const edit = [...setup.matchAll(/^```yaml title="([^"]+)"\n([\s\S]*?)\n```$/gmu)]
    .find(([, path]) => path === `${candidate}/runtime.yaml`);
  assert.ok(edit, 'show the deployed authority binding before activating it');
  const { authority } = parse(edit[2]);
  assert.equal(authority.target, target.id);
  assert.ok(authority.root.startsWith('/'));
  assert.doesNotMatch(authority.root, /\.generated|<candidate>/u);
  assert.ok(!authority.root.startsWith(target.package.root));
});

test('Compose preserves audit and authority state on shutdown', async () => {
  const tutorial = await page('src/content/docs/tutorials/integrate-evidence-candidate-with-docker-compose.mdx');
  const compose = parse(await page('../../docker/compose/docker-compose.yaml'));
  const runtime = parse(await page('../../docker/compose/runtime.docker.yaml'));
  assert.ok(compose.services.evidence.volumes.includes(`evidence-authority:${runtime.authority.root}:ro`));
  assert.ok(compose.services['authority-activate'].volumes.includes(`evidence-authority:${runtime.authority.root}`));
  assert.match(tutorial, /`sourceConnections`/u);
  assert.match(tutorial, /`authority\.target`/u);
  assert.doesNotMatch(tutorial, /^authority:$/mu);
  const start = tutorial.match(/^(docker compose -f \S+) up -d$/mu);
  assert.ok(start);
  assert.ok(tutorial.split('\n').includes(`${start[1]} down`));
  const warning = tutorial.split(':::danger').at(-1).split(':::')[0];
  for (const volume of Object.keys(compose.volumes)) assert.ok(warning.includes(volume), volume);
});

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { devNull, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

import {
  checkEvidenceLinks as runCheckEvidenceLinks,
  currentReleaseCandidateTag,
  extractEvidenceUrlsFromYaml,
} from './check-evidence-links.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const repositoryRoot = resolve(here, '../../..');

const ISOLATED_GIT_ENV = {
  GIT_CONFIG_GLOBAL: devNull,
  GIT_CONFIG_SYSTEM: devNull,
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_COUNT: '2',
  GIT_CONFIG_KEY_0: 'core.excludesfile',
  GIT_CONFIG_VALUE_0: devNull,
  GIT_CONFIG_KEY_1: 'core.attributesfile',
  GIT_CONFIG_VALUE_1: devNull,
  GIT_TERMINAL_PROMPT: '0',
};

function isolatedGitEnv() {
  const env = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (value !== undefined && (!key.startsWith('GIT_') || key === 'GIT_EXEC_PATH')) {
      env[key] = value;
    }
  }
  return Object.assign(env, ISOLATED_GIT_ENV);
}

function withIsolatedGitEnv(fn) {
  const saved = new Map();
  for (const key of new Set([...Object.keys(process.env), ...Object.keys(ISOLATED_GIT_ENV)])) {
    if (!key.startsWith('GIT_') || key === 'GIT_EXEC_PATH') continue;
    saved.set(key, process.env[key]);
    if (Object.hasOwn(ISOLATED_GIT_ENV, key)) process.env[key] = ISOLATED_GIT_ENV[key];
    else delete process.env[key];
  }
  try {
    return fn();
  } finally {
    for (const [key, value] of saved) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
}

function git(root, ...args) {
  return execFileSync('git', args, { cwd: root, encoding: 'utf8', env: isolatedGitEnv() }).trim();
}

function checkEvidenceLinks(options) {
  return withIsolatedGitEnv(() => runCheckEvidenceLinks(options));
}

function createRepository(t) {
  const root = mkdtempSync(join(tmpdir(), 'registry-evidence-links-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(resolve(root, 'docs/site/src/content/docs/explanation'), { recursive: true });
  mkdirSync(resolve(root, 'source/tree'), { recursive: true });
  writeFileSync(resolve(root, 'docs/site/src/content/docs/explanation/current.mdx'), '# Current\n');
  writeFileSync(resolve(root, 'source/file.md'), '# Source\n');
  writeFileSync(resolve(root, 'source/tree/item.txt'), 'evidence\n');
  git(root, 'init', '--quiet');
  git(root, 'config', 'user.email', 'tests@example.invalid');
  git(root, 'config', 'user.name', 'Evidence Tests');
  git(root, 'add', '.');
  git(root, 'commit', '--quiet', '-m', 'test evidence');
  git(root, 'tag', 'v1.2.3');
  return { root, commit: git(root, 'rev-parse', 'HEAD') };
}

function writeEvidenceData(
  root,
  {
    contractUrls,
    contractStatus = 'pinned-generated-snapshot',
    standardUrls,
    officialUrl,
  } = {},
) {
  const dataDir = resolve(root, 'docs/site/src/data');
  mkdirSync(resolve(dataDir, 'generated'), { recursive: true });
  const contracts = (contractUrls ?? []).map((url, index) => ({
    id: `contract-${index}`,
    status: contractStatus,
    source_of_truth: { label: `Contract ${index}`, url },
  }));
  const standards = [
    {
      id: 'standard',
      official_url: officialUrl ?? 'https://standards.example.invalid/main',
      evidence_docs: (standardUrls ?? []).map((url, index) => ({
        label: `Evidence ${index}`,
        url,
      })),
    },
  ];
  const contractsYaml = contracts
    .map(
      (entry) =>
        `- id: ${entry.id}\n  status: ${entry.status}\n  source_of_truth:\n    label: ${entry.source_of_truth.label}\n    url: ${entry.source_of_truth.url}\n`,
    )
    .join('');
  const standardsYaml = [
    '- id: standard',
    `  official_url: ${standards[0].official_url}`,
    '  evidence_docs:',
    ...standards[0].evidence_docs.flatMap((entry) => [
      `    - label: ${entry.label}`,
      `      url: ${entry.url}`,
    ]),
    '',
  ].join('\n');
  writeFileSync(resolve(dataDir, 'contracts.yaml'), contractsYaml);
  writeFileSync(resolve(dataDir, 'standards.yaml'), standardsYaml);
  writeFileSync(resolve(dataDir, 'generated/contracts.json'), `${JSON.stringify(contracts)}\n`);
  writeFileSync(resolve(dataDir, 'generated/standards.json'), `${JSON.stringify(standards)}\n`);
  return dataDir;
}

test('accepts semver tags, full commits, and root-relative current docs', (t) => {
  const { root, commit } = createRepository(t);
  const dataDir = writeEvidenceData(root, {
    contractUrls: [
      'https://github.com/registrystack/registry-stack/blob/v1.2.3/source/file.md',
    ],
    contractStatus: 'current-source',
    standardUrls: [
      `https://github.com/registrystack/registry-stack/tree/${commit}/source/tree`,
      '/explanation/current/',
    ],
    officialUrl: 'https://standards.example.invalid/unverified/current',
  });

  assert.deepEqual(checkEvidenceLinks({ repoRoot: root, dataDir, sourceRef: commit }), {
    checked: 3,
    errors: [],
  });
});

test('resolves a synced product page through its repository source', (t) => {
  const { root, commit } = createRepository(t);
  const dataDir = writeEvidenceData(root, {
    contractUrls: ['/products/thing/reference/', '/products/thing/absent/'],
    contractStatus: 'current-source',
  });
  writeFileSync(
    resolve(dataDir, 'repo-docs.yaml'),
    [
      'repos:',
      '  thing:',
      '    local: ../..',
      '    docs:',
      '      - src: source/file.md',
      '        dest: products/thing/reference',
      '      - src: source/absent.md',
      '        dest: products/thing/absent',
      '',
    ].join('\n'),
  );

  assert.deepEqual(checkEvidenceLinks({ repoRoot: root, dataDir, sourceRef: commit }), {
    checked: 2,
    errors: [
      `contracts[2]: /products/thing/absent/: does not resolve to a documentation page at release source ${commit}`,
    ],
  });
});

test('selects the exact tag from the highest valid release manifest', (t) => {
  const manifestDir = mkdtempSync(join(tmpdir(), 'registry-release-manifests-'));
  t.after(() => rmSync(manifestDir, { recursive: true, force: true }));
  for (const [releaseId, version] of [
    ['beta-29', '0.19.0'],
    ['beta-30', '0.20.0'],
  ]) {
    writeFileSync(
      resolve(manifestDir, `registry-stack-${releaseId}.yaml`),
      `stack:\n  release: ${releaseId}\n  version: ${version}\n  source_repo: registrystack/registry-stack\n  source_tag: v${version}\n`,
    );
  }

  assert.equal(currentReleaseCandidateTag(manifestDir), 'v0.20.0');
});

test('rejects release manifests whose filename and identity differ', (t) => {
  const manifestDir = mkdtempSync(join(tmpdir(), 'registry-release-manifests-'));
  t.after(() => rmSync(manifestDir, { recursive: true, force: true }));
  writeFileSync(
    resolve(manifestDir, 'registry-stack-beta-30.yaml'),
    'stack:\n  release: beta-29\n  version: 0.20.0\n  source_repo: registrystack/registry-stack\n  source_tag: v0.20.0\n',
  );

  assert.throws(() => currentReleaseCandidateTag(manifestDir), /does not match stack\.release/);
});

test('checks the exact unpublished release tag against the selected source', (t) => {
  const { root, commit } = createRepository(t);
  const dataDir = writeEvidenceData(root, {
    contractUrls: [
      'https://github.com/registrystack/registry-stack/blob/v9.9.9/source/file.md',
    ],
  });

  assert.deepEqual(
    checkEvidenceLinks({
      repoRoot: root,
      dataDir,
      sourceRef: commit,
      candidateTag: 'v9.9.9',
    }),
    { checked: 1, errors: [] },
  );
});

test('does not substitute the selected source for another missing tag', (t) => {
  const { root, commit } = createRepository(t);
  const dataDir = writeEvidenceData(root, {
    contractUrls: [
      'https://github.com/registrystack/registry-stack/blob/v9.9.8/source/file.md',
    ],
  });

  const result = checkEvidenceLinks({
    repoRoot: root,
    dataDir,
    sourceRef: commit,
    candidateTag: 'v9.9.9',
  });
  assert.match(result.errors[0], /missing Git commit or tag v9\.9\.8/);
});

test('current-source evidence must remain reachable from the selected source', (t) => {
  const { root } = createRepository(t);
  git(root, 'checkout', '--quiet', '--orphan', 'unrelated');
  git(root, 'commit', '--quiet', '-m', 'unrelated current source');
  const sourceRef = git(root, 'rev-parse', 'HEAD');
  const dataDir = writeEvidenceData(root, {
    contractUrls: [
      'https://github.com/registrystack/registry-stack/blob/v1.2.3/source/file.md',
    ],
    contractStatus: 'current-source',
  });

  const result = checkEvidenceLinks({ repoRoot: root, dataDir, sourceRef });
  assert.match(result.errors[0], /not reachable from selected current source/);
});

test('current-source evidence path must still exist at the selected source', (t) => {
  const { root } = createRepository(t);
  rmSync(resolve(root, 'source/file.md'));
  git(root, 'add', '--all');
  git(root, 'commit', '--quiet', '-m', 'remove current source path');
  const sourceRef = git(root, 'rev-parse', 'HEAD');
  const dataDir = writeEvidenceData(root, {
    contractUrls: [
      'https://github.com/registrystack/registry-stack/blob/v1.2.3/source/file.md',
    ],
    contractStatus: 'current-source',
  });

  const result = checkEvidenceLinks({ repoRoot: root, dataDir, sourceRef });
  assert.match(result.errors[0], /absent from selected current source/);
});

test('current-source evidence contents must match the selected source', (t) => {
  const { root } = createRepository(t);
  writeFileSync(resolve(root, 'source/file.md'), '# Changed source\n');
  git(root, 'add', 'source/file.md');
  git(root, 'commit', '--quiet', '-m', 'change current source contents');
  const sourceRef = git(root, 'rev-parse', 'HEAD');
  const dataDir = writeEvidenceData(root, {
    contractUrls: [
      'https://github.com/registrystack/registry-stack/blob/v1.2.3/source/file.md',
    ],
    contractStatus: 'current-source',
  });

  const result = checkEvidenceLinks({ repoRoot: root, dataDir, sourceRef });
  assert.match(result.errors[0], /contents differ from selected current source/);
});

test('pinned snapshots may differ from the selected source', (t) => {
  const { root } = createRepository(t);
  writeFileSync(resolve(root, 'source/file.md'), '# Changed source\n');
  git(root, 'add', 'source/file.md');
  git(root, 'commit', '--quiet', '-m', 'change source after pinned snapshot');
  const sourceRef = git(root, 'rev-parse', 'HEAD');
  const dataDir = writeEvidenceData(root, {
    contractUrls: [
      'https://github.com/registrystack/registry-stack/blob/v1.2.3/source/file.md',
    ],
  });

  assert.deepEqual(checkEvidenceLinks({ repoRoot: root, dataDir, sourceRef }), {
    checked: 1,
    errors: [],
  });
});

test('pinned snapshots need not retain their path at the selected source', (t) => {
  const { root } = createRepository(t);
  rmSync(resolve(root, 'source/file.md'));
  git(root, 'add', '--all');
  git(root, 'commit', '--quiet', '-m', 'remove pinned snapshot path');
  const sourceRef = git(root, 'rev-parse', 'HEAD');
  const dataDir = writeEvidenceData(root, {
    contractUrls: [
      'https://github.com/registrystack/registry-stack/blob/v1.2.3/source/file.md',
    ],
  });

  assert.deepEqual(checkEvidenceLinks({ repoRoot: root, dataDir, sourceRef }), {
    checked: 1,
    errors: [],
  });
});

test('rejects branches, short commits, missing refs, and missing paths', async (t) => {
  const { root, commit } = createRepository(t);
  const cases = [
    {
      name: 'branch',
      url: 'https://github.com/registrystack/registry-stack/blob/main/source/file.md',
      expected: /semver tags or full 40-character commits/,
    },
    {
      name: 'short commit',
      url: `https://github.com/registrystack/registry-stack/blob/${commit.slice(0, 8)}/source/file.md`,
      expected: /semver tags or full 40-character commits/,
    },
    {
      name: 'missing tag',
      url: 'https://github.com/registrystack/registry-stack/blob/v9.9.9/source/file.md',
      expected: /missing Git commit or tag/,
    },
    {
      name: 'missing path',
      url: 'https://github.com/registrystack/registry-stack/blob/v1.2.3/source/missing.md',
      expected: /missing path/,
    },
  ];

  for (const item of cases) {
    await t.test(item.name, () => {
      const dataDir = writeEvidenceData(root, { contractUrls: [item.url] });
      const result = checkEvidenceLinks({ repoRoot: root, dataDir, sourceRef: commit });
      assert.equal(result.checked, 1);
      assert.equal(result.errors.length, 1);
      assert.match(result.errors[0], item.expected);
    });
  }
});

test('rejects foreign evidence hosts but excludes official_url from the check', (t) => {
  const { root, commit } = createRepository(t);
  const dataDir = writeEvidenceData(root, {
    contractUrls: ['https://evidence.example.invalid/blob/v1.2.3/source/file.md'],
    officialUrl: 'https://github.com/registrystack/registry-stack/blob/main/source/missing.md',
  });

  const result = checkEvidenceLinks({ repoRoot: root, dataDir, sourceRef: commit });
  assert.equal(result.checked, 1);
  assert.match(result.errors[0], /external evidence URLs are not locally verifiable/);
});

test('rejects a missing current-docs route at the selected source', (t) => {
  const { root, commit } = createRepository(t);
  const dataDir = writeEvidenceData(root, { standardUrls: ['/explanation/missing/'] });
  const result = checkEvidenceLinks({ repoRoot: root, dataDir, sourceRef: commit });
  assert.match(result.errors[0], /does not resolve to a documentation page/);
});

test('rejects generated evidence data that is stale', (t) => {
  const { root, commit } = createRepository(t);
  const dataDir = writeEvidenceData(root, {
    contractUrls: [
      'https://github.com/registrystack/registry-stack/blob/v1.2.3/source/file.md',
    ],
  });
  writeFileSync(resolve(dataDir, 'generated/contracts.json'), '[]\n');

  const result = checkEvidenceLinks({ repoRoot: root, dataDir, sourceRef: commit });
  assert.equal(result.checked, 0);
  assert.match(result.errors[0], /run npm run generate/);
});

test('rejects a stale generated contract status', (t) => {
  const { root, commit } = createRepository(t);
  const dataDir = writeEvidenceData(root, {
    contractUrls: [
      'https://github.com/registrystack/registry-stack/blob/v1.2.3/source/file.md',
    ],
    contractStatus: 'current-source',
  });
  const generatedPath = resolve(dataDir, 'generated/contracts.json');
  const generated = JSON.parse(readFileSync(generatedPath, 'utf8'));
  generated[0].status = 'pinned-generated-snapshot';
  writeFileSync(generatedPath, `${JSON.stringify(generated)}\n`);

  const result = checkEvidenceLinks({ repoRoot: root, dataDir, sourceRef: commit });
  assert.match(result.errors[0], /statuses differ.*run npm run generate/);
});

test('rejects an unknown contract status', (t) => {
  const { root, commit } = createRepository(t);
  const dataDir = writeEvidenceData(root, {
    contractUrls: [
      'https://github.com/registrystack/registry-stack/blob/v1.2.3/source/file.md',
    ],
    contractStatus: 'unknown-status',
  });

  const result = checkEvidenceLinks({ repoRoot: root, dataDir, sourceRef: commit });
  assert.match(result.errors[0], /invalid status unknown-status/);
});

test('disables lazy fetching for every Git object lookup and fails closed', (t) => {
  const { root, commit } = createRepository(t);
  const dataDir = writeEvidenceData(root, {
    contractUrls: [
      `https://github.com/registrystack/registry-stack/blob/${commit}/source/missing.md`,
    ],
  });
  const wrapper = resolve(root, 'controlled-git.mjs');
  const log = resolve(root, 'controlled-git.log');
  writeFileSync(
    wrapper,
    `#!${process.execPath}
import { appendFileSync } from 'node:fs';

const object = process.argv.at(-1);
appendFileSync(${JSON.stringify(log)}, JSON.stringify({
  noLazyFetch: process.env.GIT_NO_LAZY_FETCH,
  object,
}) + '\\n');
if (process.env.GIT_NO_LAZY_FETCH !== '1') {
  appendFileSync(${JSON.stringify(log)}, 'lazy-fetch-attempted\\n');
  process.exit(0);
}
process.exit(object.includes(':') ? 1 : 0);
`,
  );
  chmodSync(wrapper, 0o755);

  const result = checkEvidenceLinks({
    repoRoot: root,
    dataDir,
    sourceRef: commit,
    gitCommand: wrapper,
  });
  assert.equal(result.checked, 1);
  assert.match(result.errors[0], /references missing path/);
  const invocations = readFileSync(log, 'utf8').trim().split('\n');
  assert.equal(invocations.length, 2);
  assert.equal(invocations.some((line) => line === 'lazy-fetch-attempted'), false);
  assert.deepEqual(
    invocations.map((line) => JSON.parse(line).noLazyFetch),
    ['1', '1'],
  );
});

test('extracts only policy-owned YAML fields', () => {
  const standards = `- id: test
  official_url: https://example.invalid/main
  evidence_docs:
    - label: source
      url: 'https://github.com/registrystack/registry-stack/blob/v1.2.3/source/file.md'
  notes: current
`;
  assert.deepEqual(extractEvidenceUrlsFromYaml(standards, 'standards'), [
    'https://github.com/registrystack/registry-stack/blob/v1.2.3/source/file.md',
  ]);
});

test('release verification resolves the exact annotated tag without installing the docs tree', () => {
  const workflow = readFileSync(resolve(repositoryRoot, '.github/workflows/release.yml'), 'utf8');
  const verifyJob = workflow.slice(
    workflow.indexOf('  verify:\n'),
    workflow.indexOf('  stage-draft:\n'),
  );
  assert.match(verifyJob, /git rev-parse --verify "refs\/tags\/\$\{tag\}\^\{\}"/);
  assert.match(verifyJob, /git merge-base --is-ancestor/);
  assert.doesNotMatch(verifyJob, /npm ci/);
});

test('Pages authenticates an exact release before build and smokes one assembled artifact', () => {
  const workflow = readFileSync(
    resolve(repositoryRoot, '.github/workflows/docs-pages.yml'),
    'utf8',
  );
  const dispatchValidation = workflow.indexOf('Validate deployment request before build');
  const docsBuild = workflow.indexOf('Build protected main at /dev/');
  const archiveAssembly = workflow.indexOf('npm run assemble:archives');
  const rootStaging = workflow.indexOf('npm run stage:production-docsets');
  const llmsCheck = workflow.indexOf('Verify current machine-readable documentation');
  const assembledCheck = workflow.indexOf('Verify assembled documentation tree');
  const localSmoke = workflow.indexOf('npm run smoke:deployment');
  const upload = workflow.indexOf('actions/upload-pages-artifact');
  const liveSmoke = workflow.lastIndexOf('smoke-docs-deployment.mjs');
  assert.ok(dispatchValidation >= 0);
  assert.ok(dispatchValidation < docsBuild);
  assert.ok(rootStaging > archiveAssembly);
  assert.ok(llmsCheck > rootStaging);
  assert.match(
    workflow.slice(llmsCheck, assembledCheck),
    /DOCS_DIST_DIR: \$\{\{ github\.workspace \}\}\/docs\/site\/dist\/dev/,
  );
  assert.match(workflow.slice(llmsCheck, assembledCheck), /DOCS_PUBLIC_BASE: \/dev\//);
  assert.ok(localSmoke > rootStaging);
  assert.ok(upload > localSmoke);
  assert.ok(liveSmoke > upload);
  assert.match(workflow, /released_tag:/);
  assert.match(workflow, /docs_sha256:/);
  assert.match(workflow, /push:\n\s+branches:\n\s+- main/);
  assert.match(workflow, /Resolve latest published docs release/);
  assert.match(workflow, /registry-stack-\$\{RELEASED_TAG\}-SHA256SUMS\.sigstore\.json/);
  assert.match(workflow, /run: npm run build:dev/);
  assert.match(workflow, /--exclude-docset "\$\{RELEASED_TAG\}"/);
  assert.doesNotMatch(workflow, /--bootstrap|registry-docset-redirect/);
});

test('isolates fixture and checker Git subprocesses from inherited Git overrides', (t) => {
  const cleanEnv = { ...process.env };
  for (const k of Object.keys(cleanEnv)) if (k.startsWith('GIT_') && k !== 'GIT_EXEC_PATH') delete cleanEnv[k];
  Object.assign(cleanEnv, {
    GIT_CONFIG_GLOBAL: devNull,
    GIT_CONFIG_SYSTEM: devNull,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_COUNT: '2',
    GIT_CONFIG_KEY_0: 'core.excludesfile',
    GIT_CONFIG_VALUE_0: devNull,
    GIT_CONFIG_KEY_1: 'core.attributesfile',
    GIT_CONFIG_VALUE_1: devNull,
  });
  const runGit = (cwd, ...args) => execFileSync('git', args, { cwd, encoding: 'utf8', env: cleanEnv }).trim();
  const outerRoot = mkdtempSync(join(tmpdir(), 'registry-evidence-links-outer-'));
  const envRoot = mkdtempSync(join(tmpdir(), 'registry-evidence-links-env-'));
  t.after(() => rmSync(outerRoot, { recursive: true, force: true }));
  t.after(() => rmSync(envRoot, { recursive: true, force: true }));
  writeFileSync(resolve(outerRoot, 'outer.md'), '# Outer\n');
  writeFileSync(resolve(outerRoot, 'staged.txt'), 'staged\n');
  runGit(outerRoot, 'init', '--quiet');
  runGit(outerRoot, 'config', 'user.email', 'outer@example.invalid');
  runGit(outerRoot, 'config', 'user.name', 'Outer');
  runGit(outerRoot, 'add', 'outer.md');
  runGit(outerRoot, 'commit', '--quiet', '-m', 'outer commit');
  runGit(outerRoot, 'tag', 'v0.1.0');
  runGit(outerRoot, 'add', 'staged.txt');
  const outerGitDir = resolve(outerRoot, '.git');
  const outerIndex = resolve(outerGitDir, 'index');
  const outerConfig = resolve(envRoot, 'override.gitconfig');
  writeFileSync(outerConfig, '[commit]\n\tgpgsign = true\n[tag]\n\tgpgsign = true\n[gpg]\n\tprogram = /nonexistent/gpg\n');
  const fakeHome = resolve(envRoot, 'home');
  const fakeXdg = resolve(envRoot, 'xdg');
  mkdirSync(resolve(fakeHome, '.config/git'), { recursive: true });
  mkdirSync(resolve(fakeXdg, 'git'), { recursive: true });
  writeFileSync(resolve(fakeHome, '.config/git/ignore'), '*.md\n*.txt\n*.mdx\n');
  writeFileSync(resolve(fakeXdg, 'git/ignore'), '*.md\n*.txt\n*.mdx\n');
  const outerHead = runGit(outerRoot, 'rev-parse', 'HEAD');
  const outerWorktree = (dir = outerRoot) =>
    readdirSync(dir, { withFileTypes: true })
      .filter((entry) => entry.name !== '.git')
      .sort((a, b) => a.name.localeCompare(b.name))
      .map((entry) => {
        const full = resolve(dir, entry.name);
        return entry.isDirectory() ? [entry.name, outerWorktree(full)] : [entry.name, readFileSync(full)];
      });
  const outerState = () => [
    runGit(outerRoot, 'for-each-ref'),
    readFileSync(resolve(outerGitDir, 'config'), 'utf8'),
    runGit(outerRoot, 'ls-files', '--stage'),
    readFileSync(outerIndex),
    readFileSync(outerConfig, 'utf8'),
    outerWorktree(),
  ];
  const before = outerState();
  const overrides = {
    GIT_DIR: outerGitDir,
    GIT_WORK_TREE: outerRoot,
    GIT_INDEX_FILE: outerIndex,
    GIT_COMMON_DIR: outerGitDir,
    GIT_OBJECT_DIRECTORY: resolve(outerGitDir, 'objects'),
    GIT_ALTERNATE_OBJECT_DIRECTORIES: resolve(outerGitDir, 'objects'),
    GIT_CONFIG: outerConfig,
    GIT_CONFIG_GLOBAL: outerConfig,
    GIT_CONFIG_SYSTEM: outerConfig,
    GIT_CONFIG_NOSYSTEM: '0',
    GIT_CONFIG_PARAMETERS: "'commit.gpgsign=true' 'tag.gpgsign=true' 'core.bare=true'",
    GIT_CONFIG_COUNT: '1',
    GIT_CONFIG_KEY_0: 'core.bare',
    GIT_CONFIG_VALUE_0: 'true',
    HOME: fakeHome,
    XDG_CONFIG_HOME: fakeXdg,
  };
  const saved = new Map();
  let fixture;
  let homeFixture;
  let result;
  try {
    for (const key of new Set([...Object.keys(process.env), ...Object.keys(overrides)])) {
      if ((!key.startsWith('GIT_') && key !== 'HOME' && key !== 'XDG_CONFIG_HOME') || key === 'GIT_EXEC_PATH') continue;
      saved.set(key, process.env[key]);
      if (Object.hasOwn(overrides, key)) process.env[key] = overrides[key];
      else delete process.env[key];
    }
    fixture = createRepository(t);
    const dataDir = writeEvidenceData(fixture.root, {
      contractUrls: ['https://github.com/registrystack/registry-stack/blob/v1.2.3/source/file.md'],
      contractStatus: 'current-source',
      standardUrls: ['/explanation/current/', 'https://github.com/registrystack/registry-stack/blob/v0.1.0/outer.md'],
    });
    result = checkEvidenceLinks({ repoRoot: fixture.root, dataDir, sourceRef: fixture.commit });
    assert.equal(process.env.GIT_DIR, outerGitDir);
    assert.equal(process.env.HOME, fakeHome);
    assert.equal(process.env.XDG_CONFIG_HOME, fakeXdg);
    delete process.env.XDG_CONFIG_HOME;
    homeFixture = createRepository(t);
  } finally {
    for (const [key, value] of saved) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
  assert.deepEqual(outerState(), before);
  assert.notEqual(fixture.commit, outerHead);
  assert.equal(resolve(fixture.root, runGit(fixture.root, 'rev-parse', '--git-dir')), resolve(fixture.root, '.git'));
  assert.equal(runGit(fixture.root, 'rev-parse', '--verify', 'refs/tags/v1.2.3^{commit}'), fixture.commit);
  const expectedFiles = [
    'docs/site/src/content/docs/explanation/current.mdx',
    'source/file.md',
    'source/tree/item.txt',
  ];
  assert.deepEqual(runGit(fixture.root, 'ls-tree', '-r', '--name-only', 'HEAD').split('\n').sort(), expectedFiles);
  assert.deepEqual(runGit(homeFixture.root, 'ls-tree', '-r', '--name-only', 'HEAD').split('\n').sort(), expectedFiles);
  assert.equal(result.checked, 3);
  assert.equal(result.errors.length, 1);
  assert.match(result.errors[0], /missing Git commit or tag v0\.1\.0/);
});

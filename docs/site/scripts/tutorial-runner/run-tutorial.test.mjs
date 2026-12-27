import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { randomInt } from 'node:crypto';
import { existsSync } from 'node:fs';
import { chmod, mkdir, mkdtemp, readdir, readFile, realpath, rm, stat, writeFile } from 'node:fs/promises';
import { createServer as createHttpServer } from 'node:http';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import test from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

import { serveNpmPackages, workspaceReleaseTag } from './toolsets.mjs';

const execFileAsync = promisify(execFile);
const runner = resolve(dirname(fileURLToPath(import.meta.url)), '../run-tutorial.mjs');
const repoRoot = resolve(dirname(runner), '../../..');

async function withPage(body, fn) {
  const dir = await realpath(await mkdtemp(join(tmpdir(), 'tutorial-runner-test.')));
  try {
    const page = join(dir, 'page.mdx');
    await writeFile(page, `---\ntitle: t\n---\n\n${body}`);
    return await fn({ dir, page });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

async function run(args, env = {}) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [runner, ...args], {
      env: { ...process.env, ...env },
    });
    return { code: 0, output: `${stdout}${stderr}` };
  } catch (error) {
    return { code: error.code ?? 1, output: `${error.stdout}${error.stderr}` };
  }
}

const fence = (meta, code) => `\`\`\`${meta}\n${code}\n\`\`\`\n\n`;

async function fakeRstack(dir, stopScript = 'printf "rstack dev %s\\n" "$*" >>"${RSTACK_FAKE_CALLS:?}"') {
  const path = join(dir, 'rstack');
  await writeFile(
    path,
    [
      '#!/bin/sh',
      'set -eu',
      'install_root=',
      'while [ "$#" -gt 0 ]; do',
      '  case "$1" in',
      '    --install-root) install_root="$2"; shift 2 ;;',
      '    --bin-dir) shift 2 ;;',
      '    *) break ;;',
      '  esac',
      'done',
      'product="$1"',
      'shift',
      'case "$product" in',
      '  breg) entrypoint=bregctl ;;',
      '  casework) entrypoint=caseworkctl ;;',
      '  evidence) entrypoint=evidencectl ;;',
      '  discovery) entrypoint=discoveryctl ;;',
      `  dev) ${stopScript}; exit 0 ;;`,
      '  *) printf "unsupported fixture product: %s\\n" "$product" >&2; exit 2 ;;',
      'esac',
      'exec "$install_root/current/components/$product/$entrypoint/$entrypoint" "$@"',
      '',
    ].join('\n'),
  );
  await chmod(path, 0o755);
  return path;
}

test('a journey runs in one shell from an empty directory, and its expectations hold', async () => {
  const body =
    '## Install\n\n' +
    fence('sh test-skip="reaches the network"', 'exit 7') +
    '## Work\n\n' +
    fence('sh', 'mkdir work\ncd work\ngreeting=hello') +
    fence('sh', 'printf \'%s\\n\' "$greeting" >said.txt\ncat said.txt\nls -A ..') +
    fence('text test-expect', 'hello\nwork');
  await withPage(body, async ({ dir, page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 0, output);
    assert.match(output, /skip {2}line 7 \(Install\): reaches the network/u);
    assert.match(output, /expect line 25: ok/u);
    assert.match(output, /tutorial PASS/u);
    assert.equal(existsSync(join(dir, 'work')), false, 'the journey must not run beside the page');
  });
});

test('a failing command stops the journey and names its fence', async () => {
  const body = '## Fail\n\n' + fence('sh', 'echo before\nfalse\necho after') + fence('sh', 'echo never');
  await withPage(body, async ({ page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 1, output);
    assert.match(output, /^before$/mu);
    assert.doesNotMatch(output, /^(after|never)$/mu);
    assert.match(output, /the sh fence at line 7 \(Fail\) failed/u);
    assert.match(output, /tutorial FAIL/u);
  });
});

test('an output that no longer matches fails after the journey completes', async () => {
  const body = '## Read\n\n' + fence('sh', "echo 'HTTP 200'") + fence('text test-expect', 'HTTP 412');
  await withPage(body, async ({ page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 1, output);
    assert.match(output, /expect line 11: output of the sh fence at line 7 does not match/u);
    assert.match(output, /expected:\n {2}HTTP 412\nactual:\n {2}HTTP 200/u);
  });
});

test('a dry run reports the plan and executes nothing', async () => {
  const body = '## A\n\n' + fence('sh', 'exit 1') + fence('text test-expect', 'x');
  await withPage(body, async ({ page }) => {
    const { code, output } = await run(['--dry-run', page]);
    assert.equal(code, 0, output);
    assert.match(output, /run {3}line 7 \(A\): exit 1/u);
    assert.match(output, /expect line 11: checks line 7/u);
  });
});

test('an annotation error fails before anything runs', async () => {
  const body = '## A\n\n' + fence('sh test-expcet', 'echo x');
  await withPage(body, async ({ page }) => {
    const { code, output } = await run(['--dry-run', page]);
    assert.equal(code, 2, output);
    assert.match(output, /line 7: unknown annotation test-expcet/u);
  });
});

test('the breg toolset serves the given binaries and stops every dev session, even after a failure', async () => {
  const body =
    '## Start\n\n' +
    fence('sh', 'breg --version\nrstack dev start work/project\nmkdir "$RSTACK_DEV_STATE_DIR/0123456789abcdef0123456789abcdef"') +
    fence('sh', 'false');
  await withPage(body, async ({ dir, page }) => {
    const calls = join(dir, 'calls.log');
    for (const name of ['breg', 'bregctl']) {
      await writeFile(join(dir, name), `#!/bin/sh\nprintf '%s %s\\n' ${name} "$*" >>'${calls}'\n`);
      await chmod(join(dir, name), 0o755);
    }
    const { code, output } = await run(['--toolset', 'breg', page], {
      BREG_BIN: join(dir, 'breg'),
      BREGCTL_BIN: join(dir, 'bregctl'),
      RSTACK_BIN: await fakeRstack(dir),
      RSTACK_FAKE_CALLS: calls,
    });
    assert.equal(code, 1, output);
    const log = await readFile(calls, 'utf8');
    assert.match(log, /^breg --version$/mu);
    assert.match(log, /^rstack dev start work\/project$/mu);
    assert.match(log, /^rstack dev stop 0123456789abcdef0123456789abcdef$/mu);
  });
});

test('the breg toolset refuses a relative binary path', async () => {
  await withPage('## A\n\n' + fence('sh', 'true'), async ({ page }) => {
    const { code, output } = await run(['--toolset', 'breg', page], {
      BREG_BIN: 'breg',
      BREGCTL_BIN: 'bregctl',
      RSTACK_BIN: await fakeRstack(dirname(page)),
    });
    assert.equal(code, 2, output);
    assert.match(output, /BREG_BIN must be an absolute path: breg/u);
  });
});

async function fakeBregBinaries(dir) {
  for (const name of ['breg', 'bregctl']) {
    await writeFile(join(dir, name), `#!/bin/sh\nprintf '%s %s\\n' ${name} "$*"\n`);
    await chmod(join(dir, name), 0o755);
  }
  return { BREG_BIN: join(dir, 'breg'), BREGCTL_BIN: join(dir, 'bregctl'), RSTACK_BIN: await fakeRstack(dir) };
}

test('the discovery toolset serves managed API calls and its selected runtime', async () => {
  const body = '## Query\n\n' +
    fence('sh', 'rstack discovery api /v1/services --url http://127.0.0.1:38080\ndiscovery --version') +
    fence('text test-expect', 'discoveryctl api /v1/services --url http://127.0.0.1:38080\ndiscovery --version');
  await withPage(body, async ({ dir, page }) => {
    for (const name of ['discovery', 'discoveryctl']) {
      await writeFile(join(dir, name), `#!/bin/sh\nprintf '%s %s\\n' ${name} "$*"\n`, { mode: 0o755 });
    }
    const { code, output } = await run(['--toolset', 'discovery', page], {
      DISCOVERY_BIN: join(dir, 'discovery'),
      DISCOVERYCTL_BIN: join(dir, 'discoveryctl'),
      RSTACK_BIN: await fakeRstack(dir),
    });
    assert.equal(code, 0, output);
    assert.match(output, /tutorial PASS/u);
  });
});

test('the discovery toolset refuses an incomplete supplied binary set', async () => {
  await withPage('## Query\n\n' + fence('sh', 'true'), async ({ dir, page }) => {
    for (const name of ['discovery', 'discoveryctl']) {
      await writeFile(join(dir, name), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    }
    const { code, output } = await run(['--toolset', 'discovery', page], {
      DISCOVERY_BIN: join(dir, 'discovery'),
      DISCOVERYCTL_BIN: join(dir, 'discoveryctl'),
      RSTACK_BIN: '',
    });
    assert.equal(code, 2, output);
    assert.match(output, /set DISCOVERY_BIN, DISCOVERYCTL_BIN, and RSTACK_BIN, or none of them to build from source/u);
  });
});

// A new directory holding one packed npm package with this manifest.
async function packNpmPackage(dir, name, manifest) {
  const packages = join(dir, name);
  const source = join(dir, `${name}-source`);
  await mkdir(packages);
  await mkdir(source);
  await writeFile(join(source, 'package.json'), JSON.stringify(manifest));
  await writeFile(join(source, 'index.js'), "module.exports = 'assembled';\n");
  await execFileAsync('npm', ['pack', '--ignore-scripts', '--pack-destination', packages], { cwd: source });
  return packages;
}

// A directory holding a packed npm package and a stand-in wheel, as
// release/scripts/assemble-registry-client-packages.py leaves its output.
async function fakeClientPackages(dir) {
  const packages = await packNpmPackage(dir, 'packages', { name: '@registrystack/client-node', version: '0.0.0-tutorial', main: 'index.js' });
  await writeFile(join(packages, 'registry_stack_client-0.0.0-py3-none-any.whl'), '');
  return packages;
}

test('the breg toolset serves the client packages to a journey that installs them, by their published names', async () => {
  const body =
    '## Install\n\n' +
    fence(
      'sh',
      'npm init -y >/dev/null\nnpm install "@registrystack/client-node@0.0.0-tutorial" >/dev/null\n' +
        "node -p \"require('@registrystack/client-node')\"\n" +
        'printf \'%s %s\\n\' "$PIP_NO_INDEX" "$(basename "$PIP_FIND_LINKS")"',
    ) +
    fence('text test-expect', 'assembled\n1 packages');
  await withPage(body, async ({ dir, page }) => {
    const { code, output } = await run(['--toolset', 'breg', page], {
      ...(await fakeBregBinaries(dir)),
      REGISTRY_CLIENT_PACKAGES_DIR: await fakeClientPackages(dir),
    });
    assert.equal(code, 0, output);
    assert.match(output, /tutorial PASS/u);
  });
});

test('a notice of npm about its own version never decides a journey, and an npm warning still does', async () => {
  const command = 'npm init -y >/dev/null';
  const page = (code) => '## Work\n\n' + fence('sh', `${code}\necho done`) + fence('text test-expect', 'done');
  await withPage(page(command), async ({ dir, page: quiet }) => {
    // The registry names a newer npm. npm asks it when it has not asked within
    // a week of this cache and is not in CI, and prints the notice.
    const registry = await serveNpmPackages(await packNpmPackage(dir, 'npm-release', { name: 'npm', version: '999.0.0' }));
    try {
      const machine = (cache) => ({ CI: 'false', npm_config_registry: registry.url, npm_config_cache: join(dir, cache, 'npm-cache') });
      for (const cache of ['bare', 'quiet', 'warning', 'bare-directory']) await mkdir(join(dir, cache));
      const bare = await execFileAsync('npm', ['init', '-y'], { cwd: join(dir, 'bare-directory'), env: { ...process.env, ...machine('bare') } });
      assert.match(bare.stderr, /New .*version of npm available!.*999\.0\.0/u);

      const passed = await run([quiet], machine('quiet'));
      assert.equal(passed.code, 0, passed.output);
      assert.doesNotMatch(passed.output, /version of npm available/u);

      const warning = join(dir, 'warning.mdx');
      await writeFile(warning, `---\ntitle: t\n---\n\n${page(`${command} --unknown-npm-option`)}`);
      const failed = await run([warning], machine('warning'));
      assert.equal(failed.code, 1, failed.output);
      assert.match(failed.output, /npm warn Unknown cli config/u);
    } finally {
      await registry.close();
    }
  });
});

test('the breg toolset neither needs nor serves the client packages to a journey that does not install them', async () => {
  const body = '## Work\n\n' + fence('sh', 'printf \'[%s]\\n\' "${PIP_FIND_LINKS:-}"') + fence('text test-expect', '[]');
  await withPage(body, async ({ dir, page }) => {
    const { code, output } = await run(['--toolset', 'breg', page], { ...(await fakeBregBinaries(dir)), REGISTRY_CLIENT_PACKAGES_DIR: 'relative' });
    assert.equal(code, 0, output);
  });
});

test('the breg toolset refuses client packages named by a relative path', async () => {
  const body = '## Install\n\n' + fence('sh', 'python -m pip install "registry-stack-client==${version}"');
  await withPage(body, async ({ dir, page }) => {
    const { code, output } = await run(['--toolset', 'breg', page], { ...(await fakeBregBinaries(dir)), REGISTRY_CLIENT_PACKAGES_DIR: 'packages' });
    assert.equal(code, 2, output);
    assert.match(output, /REGISTRY_CLIENT_PACKAGES_DIR must be an absolute path: packages/u);
  });
});

test('the harness sets no shell variable a page could use or clobber', async () => {
  const body =
    '## Work\n\n' +
    fence('sh', 'echo "harness:${OUT-}"\nOUT=dist\nstatus=kept') +
    fence('sh test-exit="3"', 'bash -c "exit 3"') +
    fence('sh', 'echo "$OUT $status"') +
    fence('text test-expect', 'dist kept');
  await withPage(body, async ({ page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 0, output);
    assert.match(output, /^harness:$/mu);
    assert.match(output, /tutorial PASS/u);
  });
});

test('the casework toolset serves all four binaries and stops the rstack dev runs a journey started', async () => {
  const body =
    '## Start\n\n' +
    fence(
      'sh',
      'casework --version\nbreg --version\n' +
        'mkdir -p -m 700 "$RSTACK_DEV_STATE_DIR/0123abcd0123abcd0123abcd0123abcd" "$RSTACK_DEV_STATE_DIR/4567ef014567ef014567ef014567ef01"\n' +
        'rstack dev start .',
    ) +
    fence('sh', 'false');
  await withPage(body, async ({ dir, page }) => {
    const calls = join(dir, 'calls.log');
    for (const name of ['casework', 'caseworkctl', 'breg', 'bregctl']) {
      await writeFile(join(dir, name), `#!/bin/sh\nprintf '%s %s\\n' ${name} "$*" >>'${calls}'\n`);
      await chmod(join(dir, name), 0o755);
    }
    const { code, output } = await run(['--toolset', 'casework', page], {
      CASEWORK_BIN: join(dir, 'casework'),
      CASEWORKCTL_BIN: join(dir, 'caseworkctl'),
      BREG_BIN: join(dir, 'breg'),
      BREGCTL_BIN: join(dir, 'bregctl'),
      RSTACK_BIN: await fakeRstack(dir),
      RSTACK_FAKE_CALLS: calls,
    });
    assert.equal(code, 1, output);
    const log = (await readFile(calls, 'utf8')).trim().split('\n');
    assert.deepEqual(log, ['casework --version', 'breg --version', 'rstack dev start .', 'rstack dev stop 0123abcd0123abcd0123abcd0123abcd', 'rstack dev stop 4567ef014567ef014567ef014567ef01']);
  });
});

test('the breg toolset stops the rstack dev runs a journey started', async () => {
  const body =
    '## Start\n\n' +
    fence('sh', 'mkdir -p -m 700 "$RSTACK_DEV_STATE_DIR/0123abcd0123abcd0123abcd0123abcd"\nrstack dev start .');
  await withPage(body, async ({ dir, page }) => {
    const calls = join(dir, 'calls.log');
    const { code, output } = await run(['--toolset', 'breg', page], {
      ...(await fakeBregBinaries(dir)),
      RSTACK_FAKE_CALLS: calls,
    });
    assert.equal(code, 0, output);
    assert.deepEqual((await readFile(calls, 'utf8')).trim().split('\n'), ['rstack dev start .', 'rstack dev stop 0123abcd0123abcd0123abcd0123abcd']);
  });
});

test('an expectation ignores the notice rstack dev prints when other runs are live', async () => {
  const body =
    '## Start\n\n' +
    fence('sh', "echo 'rstack dev: run 0123abcd is still live; stop it with rstack dev stop 0123abcd0123abcd0123abcd0123abcd' >&2\n" +
      "echo 'rstack dev: 2 runs are still live (0123abcd, 4567ef01); stop one with rstack dev stop 0123abcd0123abcd0123abcd0123abcd' >&2\necho ready") +
    fence('text test-expect', 'ready');
  await withPage(body, async ({ page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 0, output);
  });
});

test('the casework toolset takes all five binaries or none', async () => {
  await withPage('## A\n\n' + fence('sh', 'true'), async ({ dir, page }) => {
    const { code, output } = await run(['--toolset', 'casework', page], {
      CASEWORK_BIN: join(dir, 'casework'),
      CASEWORKCTL_BIN: '',
      BREG_BIN: '',
      BREGCTL_BIN: '',
    });
    assert.equal(code, 2, output);
    assert.match(output, /set CASEWORK_BIN, CASEWORKCTL_BIN, BREG_BIN, BREGCTL_BIN, and RSTACK_BIN, or none of them to build from source/u);
  });
});

test('a test-edit block changes the file it names, relative to where the reader stands', async () => {
  const body =
    '## Setup\n\n' +
    fence('sh', "mkdir work\ncd work\nprintf 'a: 1\\n  b: 2\\n' >conf.yaml") +
    '## Edit\n\n' +
    fence('diff title="conf.yaml" test-edit', '-b: 2\n+b: 3') +
    fence('sh', 'cat conf.yaml') +
    fence('text test-expect', 'a: 1\n  b: 3');
  await withPage(body, async ({ page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 0, output);
    assert.match(output, /edited conf\.yaml/u);
    assert.match(output, /tutorial PASS/u);
  });
});

test('an edit that cannot be applied stops the journey and names its block', async () => {
  const body = '## Edit\n\n' + fence('sh', 'echo "a: 1" >conf.yaml') + fence('diff title="conf.yaml" test-edit', '-b: 2\n+b: 3');
  await withPage(body, async ({ page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 1, output);
    assert.match(output, /the edit at line 11 \(Edit\) failed/u);
    assert.match(output, /conf\.yaml: its lines match no place in the file/u);
  });
});

test('test-exit expects a refusal, and a command that succeeds instead fails the journey', async () => {
  const refused = '## Check\n\n' + fence('sh test-exit="3"', "echo 'check refused.'\nsh -c 'exit 3'") + fence('text test-expect', 'check refused.');
  await withPage(refused, async ({ page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 0, output);
    assert.match(output, /tutorial PASS/u);
  });
  const accepted = '## Check\n\n' + fence('sh test-exit="3"', 'echo accepted');
  await withPage(accepted, async ({ page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 1, output);
    assert.match(output, /the sh fence at line 7 \(Check\) exited 0; the page expects 3/u);
  });
});

test('pages given together replay in one reader directory, each in a fresh shell', async () => {
  await withPage('## First\n\n' + fence('sh', 'mkdir work\nshared=yes\ncd work'), async ({ dir, page }) => {
    const second = join(dir, 'second.mdx');
    await writeFile(second, '---\ntitle: s\n---\n\n## Second\n\n' + fence('sh', 'ls\necho "shared=${shared:-unset}"') + fence('text test-expect', 'work\nshared=unset') + fence('text test-excerpt', 'shared=unset'));
    const { code, output } = await run([page, second]);
    assert.equal(code, 0, output);
    assert.match(output, /==> page\.mdx line 7 \(First\)/u);
    assert.match(output, /expect second\.mdx line 12: ok/u);
    assert.match(output, /excerpt second\.mdx line 17: ok/u);
    const plan = await run(['--dry-run', page, second]);
    assert.match(plan.output, /excerpt second\.mdx line 17: checks line 7/u);
  });
});

test('test-capture copies one inert argument across pages and uses the latest value', async () => {
  const capture = 'text test-excerpt test-capture';
  const body =
    fence('sh', 'printf "  Run first-id ready\\nextra output\\n  breg headers %s\\n" "$SAMPLE_PATH"') +
    fence(capture, 'Run <run-id> ready\n  breg headers <editor-file>') +
    fence('sh', 'test "<run-id>" = first-id\nprintf "Run second-id ready\\n"') +
    fence(capture, 'Run <run-id> ready');
  await withPage(body, async ({ dir, page }) => {
    const second = join(dir, 'second.mdx');
    await writeFile(second, fence('sh', [
      'set -- "<run-id>" "@<editor-file>" "<editor-file>" "<run-id>"/path',
      'test "$#" = 4',
      'test "$1" = second-id',
      'test "$2" = "@$SAMPLE_PATH"',
      'test "$3" = "$SAMPLE_PATH"',
      'test "$4" = second-id/path',
      'test ! -e executed',
      'printf "%s\\n" "$@"',
    ].join('\n')));
    const { code, output } = await run([page, second], {
      SAMPLE_PATH: '/sample path/$(touch executed); `touch executed` "$HOME" \' *',
    });
    assert.equal(code, 0, output);
    assert.doesNotMatch(output, /first-id|second-id|sample path/u);
  });
});

test('the BReg client page reuses the captured run ID in a fresh shell without logging it', async () => {
  const body = fence('sh', 'mkdir contacts\nprintf "Run sample-id ready\\n"') +
    fence('text test-excerpt test-capture', 'Run <run-id> ready');
  await withPage(body, async ({ dir, page }) => {
    const client = join(dir, 'query-breg-client.mdx');
    await writeFile(client, fence('sh test-cwd="contacts"', 'test "$run_id" = sample-id') +
      fence('sh', 'printf "%s\\n" "$run_id"'));
    const { code, output } = await run([page, client], { run_id: 'stale' });
    assert.equal(code, 0, output);
    assert.doesNotMatch(output, /sample-id/u);
  });
});

test('test-capture supports plain and exported assignments without evaluating values', async () => {
  const body =
    fence('sh', 'printf "  breg headers %s\\n" "$SAMPLE_PATH"') +
    fence('text test-excerpt test-capture', '  breg headers <editor-file>') +
    fence('sh', 'local_file="<editor-file>"\nexport EDITOR_FILE="<editor-file>"') +
    fence('sh', [
      'test "$local_file" = "$SAMPLE_PATH"',
      'bash -c \'test "$EDITOR_FILE" = "$SAMPLE_PATH"\'',
      'test ! -e executed',
      'printf "%s\\n" "$EDITOR_FILE"',
    ].join('\n'));
  await withPage(body, async ({ page }) => {
    const { code, output } = await run([page], { SAMPLE_PATH: '/sample path/$(touch executed); *' });
    assert.equal(code, 0, output);
    assert.doesNotMatch(output, /sample path/u);
  });
});

test('a captured value cannot supply the command itself', async () => {
  const body = fence('sh', 'echo "Run true ready"') +
    fence('text test-excerpt test-capture', 'Run <run-id> ready') +
    fence('sh', '"<run-id>"');
  await withPage(body, async ({ page }) => {
    const { code, output } = await run([page]);
    assert.notEqual(code, 0, output);
  });
});

test('test-capture stops on missing or ambiguous lines without printing output', async () => {
  for (const [lines, count] of [['Run  ready', 0], ['Run sample-id ready\nRun another-id ready', 2]]) {
    const body = fence('sh', 'printf "%s\\n" "$LINES_TO_PRINT"') +
      fence('text test-excerpt test-capture', 'Run <run-id> ready') + fence('sh', 'echo never');
    await withPage(body, async ({ page }) => {
      const { code, output } = await run([page], { LINES_TO_PRINT: lines });
      assert.equal(code, 1, output);
      assert.match(output, new RegExp(`<run-id>.*found ${count}`, 'u'));
      assert.doesNotMatch(output, /sample-id|another-id|never/u);
    });
  }
});

test('test-capture requires every displayed line in order', async () => {
  for (const [lines, reason] of [
    ['Run example-id ready', /<url>.*found 0/u],
    ['breg example-url\nRun example-id ready', /<url>.*out of order/u],
    ['Run example-id ready\nbreg example-url\nbreg example-url', /<url>.*found 2/u],
  ]) {
    const body = fence('sh', 'printf "%s\\n" "$LINES_TO_PRINT"') +
      fence('text test-excerpt test-capture', 'Run <id> ready\n  breg <url>') + fence('sh', 'echo never');
    await withPage(body, async ({ page }) => {
      const { code, output } = await run([page], { LINES_TO_PRINT: lines });
      assert.equal(code, 1, output);
      assert.match(output, reason);
      assert.doesNotMatch(output, /example-id|example-url|never/u);
    });
  }
});

test('a failed command using a captured argument keeps the value out of diagnostics', async () => {
  const body = fence('sh', 'echo "Run sample-id ready"') +
    fence('text test-excerpt test-capture', 'Run <run-id> ready') +
    fence('sh', 'echo "<run-id>" >&2\nfalse');
  await withPage(body, async ({ page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 1, output);
    assert.match(output, /sh fence at line 13 failed/u);
    assert.doesNotMatch(output, /sample-id/u);
  });
});

test('a file excerpt is checked against the file as it stood at that point of the journey', async () => {
  const body =
    '## Write\n\n' +
    fence('sh', "printf 'a: 1\\n  b: 2\\n' >conf.yaml") +
    fence('yaml test-excerpt="conf.yaml"', 'b: 2') +
    fence('sh', "printf 'a: 1\\n  b: 3\\n' >conf.yaml\nprintf 'done\\n{\\n  \"b\": 3,\\n  \"c\": 4\\n}\\n'") +
    fence('json test-excerpt', '{"b": 3}');
  await withPage(body, async ({ page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 0, output);
    assert.match(output, /excerpt line 11: ok/u);
    assert.match(output, /excerpt line 20: ok/u);
    const plan = await run(['--dry-run', page]);
    assert.match(plan.output, /excerpt line 11: conf\.yaml/u);
    assert.match(plan.output, /excerpt line 20: checks line 15/u);
  });
});

test('an excerpt that is not there fails after the journey, and a missing file stops it', async () => {
  const absent = '## Read\n\n' + fence('sh', "echo '{\"b\": 3}'") + fence('json test-excerpt', '{"b": 4}');
  await withPage(absent, async ({ page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 1, output);
    assert.match(output, /excerpt line 11: the output of the sh fence at line 7 does not contain it/u);
    assert.match(output, /closest: at \$\.b: expected 4, got 3/u);
  });
  const missing = '## Read\n\n' + fence('yaml test-excerpt="nowhere.yaml"', 'b: 2') + fence('sh', 'echo never');
  await withPage(missing, async ({ page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 1, output);
    assert.match(output, /the excerpt at line 7 \(Read\) failed/u);
    assert.match(output, /nowhere\.yaml/u);
    assert.doesNotMatch(output, /^never$/mu);
  });
});

test('a test-retry fence runs again until the output the page shows arrives', async () => {
  const counted = (meta) =>
    '## Read\n\n' + fence(meta, "echo x >>count\nprintf 'run %s\\n' \"$(wc -l <count | tr -d ' ')\"") + fence('text test-expect', 'run 3');
  await withPage(counted('sh test-retry="5"'), async ({ page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 0, output);
    assert.match(output, /^again \(1\/5\)\nagain \(2\/5\)\nrun 3$/mu);
    assert.doesNotMatch(output, /again \(3\/5\)/u);
    assert.match(output, /expect line 12: ok/u);
    const plan = await run(['--dry-run', page]);
    assert.match(plan.output, /run {3}line 7 \(Read\): echo x >>count \(again for up to 5s until its output arrives\)/u);
  });
  await withPage(counted('sh'), async ({ page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 1, output);
    assert.match(output, /expected:\n {2}run 3\nactual:\n {2}run 1/u);
  });
});

test('a test-retry fence whose output never arrives fails after the journey, and a failing run stops it', async () => {
  const never = '## Read\n\n' + fence('sh test-retry="2"', "echo '{\"deliveries\": []}'") + fence('json test-excerpt', '{"status": "received"}');
  await withPage(never, async ({ page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 1, output);
    assert.match(output, /^again \(2\/2\)$/mu);
    assert.doesNotMatch(output, /again \(3\/2\)/u);
    assert.match(output, /excerpt line 11: the output of the sh fence at line 7 does not contain it/u);
  });
  const failing =
    '## Read\n\n' + fence('sh test-retry="5"', 'echo x >>count\ntest "$(wc -l <count)" -lt 2\necho first') + fence('text test-expect', 'never') + fence('sh', 'echo after');
  await withPage(failing, async ({ page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 1, output);
    assert.match(output, /^again \(1\/5\)$/mu);
    assert.doesNotMatch(output, /^after$/mu);
    assert.match(output, /the sh fence at line 7 \(Read\) failed/u);
  });
});

async function withGateDocs(pages, fn) {
  const dir = await realpath(await mkdtemp(join(tmpdir(), 'tutorial-runner-gate.')));
  try {
    for (const [slug, text] of Object.entries(pages)) {
      await mkdir(dirname(join(dir, 'docs', slug)), { recursive: true });
      await writeFile(join(dir, 'docs', `${slug}.mdx`), `---\ntitle: t\n${text}`);
    }
    for (const name of ['breg', 'bregctl']) {
      await writeFile(join(dir, name), `#!/bin/sh\nprintf '%s %s\\n' ${name} "$*"\n`);
      await chmod(join(dir, name), 0o755);
    }
    const env = {
      TUTORIAL_DOCS_ROOT: join(dir, 'docs'),
      BREG_BIN: join(dir, 'breg'),
      BREGCTL_BIN: join(dir, 'bregctl'),
      RSTACK_BIN: await fakeRstack(dir),
    };
    return await fn(env);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

const GATE_PAGES = {
  'tutorials/first': 'tutorial_test:\n  toolset: breg\n---\n\n## One\n\n```sh\nbregctl init work\nmkdir work\n```\n',
  'tutorials/second':
    'tutorial_test:\n  toolset: breg\n  after: tutorials/first\n---\n\n## Two\n\n```sh\nls\nbregctl check work\n```\n\n```text test-expect\nwork\nbregctl check work\n```\n',
  'tutorials/later': 'tutorial_test:\n  toolset: breg\n  skip: needs a production database\n---\n\n```sh\nbregctl deploy\n```\n',
};

const SHARD_PAGES = {
  'tutorials/first': 'tutorial_test:\n  toolset: breg\n---\n\n## One\n\n```sh\nbregctl init work\nmkdir work\n```\n',
  'tutorials/second': 'tutorial_test:\n  toolset: breg\n---\n\n## Two\n\n```sh\nbregctl init two\nmkdir two\n```\n',
  'tutorials/third': 'tutorial_test:\n  toolset: breg\n---\n\n## Three\n\n```sh\nbregctl init three\nmkdir three\n```\n',
  'tutorials/skipped': 'tutorial_test:\n  toolset: breg\n  skip: needs a production database\n---\n\n```sh\nbregctl deploy\n```\n',
};

test('a gate shard runs its round-robin share, and the shards cover every journey once', async () => {
  await withGateDocs(SHARD_PAGES, async (env) => {
    const whole = await run(['--gate', 'breg', '--dry-run'], env);
    assert.equal(whole.code, 0, whole.output);
    const journeys = [...whole.output.matchAll(/^journey (\S+)$/gmu)].map((match) => match[1]);
    assert.equal(journeys.length, 3);
    const shards = [];
    for (const shard of ['1/2', '2/2']) {
      const plan = await run(['--gate', 'breg', '--shard', shard, '--dry-run'], env);
      assert.equal(plan.code, 0, plan.output);
      assert.match(plan.output, new RegExp(`gate shard ${shard.replace('/', '\\/')}: \\d+ of 3 journeys`, 'u'));
      shards.push([...plan.output.matchAll(/^journey (\S+)$/gmu)].map((match) => match[1]));
      const replayed = await run(['--gate', 'breg', '--shard', shard], env);
      assert.equal(replayed.code, 0, replayed.output);
      assert.match(replayed.output, new RegExp(`gate PASS: \\d+ journeys? replayed of shard ${shard.replace('/', '\\/')}, 1 page skipped`, 'u'));
    }
    assert.deepEqual([...shards[0], ...shards[1]].sort(), journeys.sort());
    assert.deepEqual(shards[0].filter((slug) => shards[1].includes(slug)), []);
  });
});

test('a shard beyond the journey count refuses instead of passing empty', async () => {
  await withGateDocs(SHARD_PAGES, async (env) => {
    const { code, output } = await run(['--gate', 'breg', '--shard', '4/4'], env);
    assert.equal(code, 2, output);
    assert.match(output, /gate shard 4\/4 would replay none of the 3 journeys; lower the shard count/u);
  });
});

test('a shard must name a gate and a valid position', async () => {
  assert.match((await run(['--shard', '1/2', 'page.mdx'])).output, /--shard needs --gate/u);
  assert.match((await run(['--gate', 'breg', '--shard', '0/2'])).output, /--shard is I\/N/u);
  assert.match((await run(['--gate', 'breg', '--shard', '3/2'])).output, /I is beyond N/u);
  assert.match((await run(['--gate', 'breg', '--shard', '2/1'])).output, /--shard is I\/N/u);
});

test('a gate replays every declared journey and names the skipped pages', async () => {
  await withGateDocs(GATE_PAGES, async (env) => {
    const plan = await run(['--gate', 'breg', '--dry-run'], env);
    assert.equal(plan.code, 0, plan.output);
    assert.match(plan.output, /skip  page tutorials\/later: needs a production database/u);
    assert.match(plan.output, /journey tutorials\/first -> tutorials\/second/u);
    assert.match(plan.output, /run {3}first\.mdx line 9 \(One\): bregctl init work/u);
    const { code, output } = await run(['--gate', 'breg'], env);
    assert.equal(code, 0, output);
    assert.match(output, /expect second\.mdx line 15: ok/u);
    assert.match(output, /gate PASS: 1 journey replayed, 1 page skipped/u);
  });
});

test('a gate with a coverage gap runs nothing and names the page', async () => {
  const pages = { ...GATE_PAGES, 'start/new': '---\n\n```sh\nbreg --version\n```\n' };
  await withGateDocs(pages, async (env) => {
    const { code, output } = await run(['--gate', 'breg'], env);
    assert.equal(code, 2, output);
    assert.match(output, /start\/new\.mdx runs breg commands but declares no tutorial_test/u);
    assert.doesNotMatch(output, /==>/u);
  });
});

test('a gate needs a toolset that names its commands, and no pages beside it', async () => {
  assert.match((await run(['--gate', 'none'])).output, /toolset none has no commands to gate/u);
  assert.match((await run(['--gate', 'breg', 'page.mdx'])).output, /--gate takes no pages/u);
});

test('a journey whose page asks for the checkout starts at the root of a copy of it', async () => {
  const dir = await realpath(await mkdtemp(join(tmpdir(), 'tutorial-runner-checkout.')));
  try {
    const page = join(dir, 'page.mdx');
    await writeFile(
      page,
      '---\ntitle: t\ntutorial_test:\n  toolset: none\n  checkout: true\n---\n\n' +
        fence('sh', 'test -f docs/site/scripts/run-tutorial.mjs\ntest ! -e .git\nprintf copied') +
        fence('text test-expect', 'copied'),
    );
    const plan = await run(['--dry-run', page]);
    assert.match(plan.output, /^start in a copy of the checkout$/mu);
    const { code, output } = await run([page]);
    assert.equal(code, 0, output);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('teardown stops only run IDs and ignores retained project state', async () => {
  const dir = await realpath(await mkdtemp(join(tmpdir(), 'tutorial-runner-inherited.')));
  try {
    const page = join(dir, 'page.mdx');
    await writeFile(
      page,
      '---\ntitle: t\ntutorial_test:\n  toolset: breg\n  checkout: true\n---\n\n' +
        fence('sh', 'mkdir "$RSTACK_DEV_STATE_DIR/0123456789abcdef0123456789abcdef" "$RSTACK_DEV_STATE_DIR/development-project-fixture"'),
    );
    const calls = join(dir, 'calls.log');
    for (const name of ['breg', 'bregctl']) {
      await writeFile(join(dir, name), `#!/bin/sh\nprintf '%s %s\\n' ${name} "$*" >>'${calls}'\n`);
      await chmod(join(dir, name), 0o755);
    }
    const { code, output } = await run(['--toolset', 'breg', page], {
      BREG_BIN: join(dir, 'breg'),
      BREGCTL_BIN: join(dir, 'bregctl'),
      RSTACK_BIN: await fakeRstack(dir),
      RSTACK_FAKE_CALLS: calls,
    });
    assert.equal(code, 0, output);
    const stops = (await readFile(calls, 'utf8')).split('\n').filter((line) => line.startsWith('rstack dev stop'));
    assert.equal(stops.length, 1, stops.join('\n'));
    assert.equal(stops[0], 'rstack dev stop 0123456789abcdef0123456789abcdef');
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('an interrupt stops the whole journey and shows what the running fence printed', async () => {
  const body = (marker) => '## Wait\n\n' + fence('sh', `echo started\n: >'${marker}'\nsleep 300\necho never`);
  await withPage('', async ({ dir, page }) => {
    const marker = join(dir, 'started');
    await writeFile(page, `---\ntitle: t\n---\n\n${body(marker)}`);
    const child = spawn(process.execPath, [runner, page], { stdio: ['ignore', 'pipe', 'pipe'] });
    let output = '';
    child.stdout.on('data', (chunk) => {
      output += chunk;
    });
    child.stderr.on('data', (chunk) => {
      output += chunk;
    });
    const closed = new Promise((resolvePromise) => child.on('close', resolvePromise));
    while (!existsSync(marker)) {
      assert.equal(child.exitCode, null, output);
      await sleep(10);
    }
    const sent = Date.now();
    child.kill('SIGINT');
    const code = await closed;
    assert.equal(code, 130, output);
    assert.ok(Date.now() - sent < 60_000, 'the fence must be stopped, not waited for');
    assert.match(output, /tutorial interrupted during the sh fence at line 7 \(Wait\)/u);
    assert.match(output, /^started$/mu);
    assert.doesNotMatch(output, /^never$/mu);
  });
});

test('a fence that exits its shell stops the journey, on any page', async () => {
  await withPage('## First\n\n' + fence('sh', 'echo one\nexit 0') + fence('sh', 'echo never'), async ({ dir, page }) => {
    const second = join(dir, 'second.mdx');
    await writeFile(second, '---\ntitle: s\n---\n\n## Second\n\n' + fence('sh', 'echo second'));
    const { code, output } = await run([page, second]);
    assert.equal(code, 1, output);
    assert.match(output, /the sh fence at page\.mdx line 7 \(First\) ended the shell early/u);
    assert.doesNotMatch(output, /^(never|second)$/mu);
  });
});

test('a page the shell cannot parse is blamed, not the fence before it', async () => {
  await withPage('## First\n\n' + fence('sh', 'echo one'), async ({ dir, page }) => {
    const second = join(dir, 'second.mdx');
    await writeFile(second, '---\ntitle: s\n---\n\n## Second\n\n' + fence('sh', "echo 'unclosed"));
    const { code, output } = await run([page, second]);
    assert.equal(code, 1, output);
    assert.match(output, /second\.mdx failed with exit status 2 before its first block ran/u);
    assert.doesNotMatch(output, /the sh fence at page\.mdx/u);
  });
});

test('the work directory is removed after a journey, even where it made a directory read-only', async () => {
  const body = '## Lock\n\n' + fence('sh', 'mkdir -p locked/inner\ntouch locked/inner/file\nchmod 500 locked/inner\nchmod 000 locked');
  await withPage(body, async ({ dir, page }) => {
    const temp = join(dir, 'tmp');
    await mkdir(temp);
    const { code, output } = await run([page], { TMPDIR: temp });
    assert.equal(code, 0, output);
    assert.deepEqual(await readdir(temp), []);
  });
});

test('teardown finds a session\'s control socket and runtime file as the journey left them', async () => {
  const body =
    '## Start\n\n' +
    fence(
      'sh',
      'mkdir "$RSTACK_DEV_STATE_DIR/0123456789abcdef0123456789abcdef"\ncd "$RSTACK_DEV_STATE_DIR/0123456789abcdef0123456789abcdef"\n' +
        "python3 -c 'import socket; socket.socket(socket.AF_UNIX).bind(\"control.sock\")'\n" +
        'chmod 600 control.sock\ntouch runtime.yaml\nchmod 400 runtime.yaml',
    );
  await withPage(body, async ({ dir, page }) => {
    const modes = join(dir, 'modes.log');
    await writeFile(join(dir, 'breg'), '#!/bin/sh\n');
    const fakeStop = `python3 -c 'import os, sys; print(*(oct(os.lstat(p).st_mode & 0o777) for p in sys.argv[1:]))' "$RSTACK_DEV_STATE_DIR/$2/control.sock" "$RSTACK_DEV_STATE_DIR/$2/runtime.yaml" >'${modes}'`;
    await writeFile(join(dir, 'bregctl'), '#!/bin/sh\n');
    await chmod(join(dir, 'breg'), 0o755);
    await chmod(join(dir, 'bregctl'), 0o755);
    const { code, output } = await run(['--toolset', 'breg', page], {
      BREG_BIN: join(dir, 'breg'),
      BREGCTL_BIN: join(dir, 'bregctl'),
      RSTACK_BIN: await fakeRstack(dir, fakeStop),
    });
    assert.equal(code, 0, output);
    assert.equal(await readFile(modes, 'utf8'), '0o600 0o400\n');
  });
});

test('--keep-failed retains private diagnostics after stopping owned sessions', async () => {
  const body = '## Fail\n\n' + fence('sh', 'mkdir "$RSTACK_DEV_STATE_DIR/0123456789abcdef0123456789abcdef"\necho startup-category >diagnostic.log\nfalse');
  await withPage(body, async ({ dir, page }) => {
    const temp = join(dir, 'tmp');
    await mkdir(temp);
    const stopped = join(dir, 'stopped.log');
    await writeFile(join(dir, 'breg'), '#!/bin/sh\n');
    await writeFile(join(dir, 'bregctl'), `#!/bin/sh\nprintf '%s\\n' "$*" >'${stopped}'\n`);
    await chmod(join(dir, 'breg'), 0o755);
    await chmod(join(dir, 'bregctl'), 0o755);
    const { code, output } = await run(['--keep-failed', '--toolset', 'breg', page], {
      TMPDIR: temp,
      BREG_BIN: join(dir, 'breg'),
      BREGCTL_BIN: join(dir, 'bregctl'),
      RSTACK_BIN: await fakeRstack(dir),
      RSTACK_FAKE_CALLS: stopped,
    });
    assert.equal(code, 1, output);
    assert.match(output, /failed journey artifacts retained/u);
    assert.match(await readFile(stopped, 'utf8'), /^rstack dev stop 0123456789abcdef0123456789abcdef$/mu);
    const roots = await readdir(temp);
    assert.equal(roots.length, 1);
    const retained = join(temp, roots[0]);
    assert.equal((await stat(retained)).mode & 0o777, 0o700);
    assert.equal(await readFile(join(retained, 'reader/diagnostic.log'), 'utf8'), 'startup-category\n');
  });
});

test('a session that cannot be stopped keeps the work directory and fails the journey', async () => {
  const body = '## Start\n\n' + fence('sh', 'mkdir "$RSTACK_DEV_STATE_DIR/0123456789abcdef0123456789abcdef"');
  await withPage(body, async ({ dir, page }) => {
    const temp = join(dir, 'tmp');
    await mkdir(temp);
    await writeFile(join(dir, 'breg'), '#!/bin/sh\n');
    await writeFile(join(dir, 'bregctl'), '#!/bin/sh\necho "stop refused" >&2\nexit 1\n');
    await chmod(join(dir, 'breg'), 0o755);
    await chmod(join(dir, 'bregctl'), 0o755);
    const { code, output } = await run(['--toolset', 'breg', page], {
      TMPDIR: temp,
      BREG_BIN: join(dir, 'breg'),
      BREGCTL_BIN: join(dir, 'bregctl'),
      RSTACK_BIN: await fakeRstack(dir, 'echo "stop refused" >&2; exit 1'),
    });
    assert.equal(code, 1, output);
    assert.match(output, /tutorial PASS/u);
    assert.match(output, /stop refused/u);
    assert.match(output, /keeping \/\S+: stop the sessions it holds, then remove it/u);
    assert.equal((await readdir(temp)).length, 1);
  });
});

const reviewedNoticeJourney =
  '## Start\n\n' +
  fence('sh', 'mkdir -p products/coordinator/examples/reviewed-notice') +
  fence('python title="products/coordinator/examples/reviewed-notice/session.py" test-file', [
    'import os, sys',
    'from pathlib import Path',
    'assert sys.argv[1:3] == ["stop", "--session-dir"]',
    'session = Path(sys.argv[3])',
    'state_dir = Path(os.environ["RSTACK_DEV_STATE_DIR"])',
    'assert (state_dir / "fixture-run").is_file()',
    'assert (session / "session.json").read_text().strip() == \'{"status":"starting"}\'',
    'Path(os.environ["REVIEWED_NOTICE_TEST_STOP_LOG"]).write_text(str(session))',
    'if os.environ["REVIEWED_NOTICE_TEST_STOP_FAIL"] == "1":',
    '    raise SystemExit("fixture stop refused")',
  ].join('\n')) +
  fence('sh', [
    'reviewed_notice_session="${REVIEWED_NOTICE_SESSION_DIR:-tutorial-work/reviewed-notice}"',
    'mkdir -p "$reviewed_notice_session"',
    'touch "$RSTACK_DEV_STATE_DIR/fixture-run"',
    'printf \'{"status":"starting"}\\n\' >"$reviewed_notice_session/session.json"',
    'echo "fixture receipt written"',
  ].join('\n'));

async function fakeReviewedNoticeEnvironment(dir) {
  const tmp = join(dir, 'tmp');
  const packages = join(dir, 'packages');
  const callerSession = join(dir, 'caller session');
  await Promise.all([mkdir(tmp), mkdir(packages), mkdir(callerSession)]);
  await writeFile(join(callerSession, 'session.json'), 'caller receipt\n');
  const version = workspaceReleaseTag(repoRoot).slice(1);
  await writeFile(join(packages, `registry_stack_client-${version}-py3-none-any.whl`), '');
  const bin = join(dir, 'fake-tool');
  await writeFile(bin, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  return {
    TMPDIR: tmp,
    RSTACK_BIN: bin,
    COORDINATOR_BIN: bin,
    COORDINATORCTL_BIN: bin,
    BREG_BIN: bin,
    BREGCTL_BIN: bin,
    CASEWORK_BIN: bin,
    CASEWORKCTL_BIN: bin,
    REGISTRY_CLIENT_PACKAGES_DIR: packages,
    RSTACK_DEV_STATE_DIR: join(dir, 'caller-rstack-dev'),
    REVIEWED_NOTICE_SESSION_DIR: callerSession,
    REVIEWED_NOTICE_TEST_STOP_LOG: join(dir, 'stopped.log'),
    REVIEWED_NOTICE_TEST_STOP_FAIL: '0',
  };
}

test('a reviewed-notice stop failure retains the runner-owned receipt', async () => {
  await withPage(reviewedNoticeJourney, async ({ dir, page }) => {
    const env = await fakeReviewedNoticeEnvironment(dir);
    const { code, output } = await run(['--toolset', 'coordinator', page], { ...env, REVIEWED_NOTICE_TEST_STOP_FAIL: '1' });
    assert.equal(code, 1, output);
    assert.match(output, /tutorial PASS/u);
    assert.match(output, /fixture stop refused/u);
    assert.match(output, /keeping \/\S+: stop the sessions it holds, then remove it/u);
    const roots = await readdir(env.TMPDIR);
    assert.equal(roots.length, 1);
    const root = join(env.TMPDIR, roots[0]);
    const session = join(root, 'reader', 'tutorial-work', 'reviewed-notice');
    assert.equal(await readFile(env.REVIEWED_NOTICE_TEST_STOP_LOG, 'utf8'), session);
    assert.equal(await readFile(join(session, 'session.json'), 'utf8'), '{"status":"starting"}\n');
    assert.equal(await readFile(join(env.REVIEWED_NOTICE_SESSION_DIR, 'session.json'), 'utf8'), 'caller receipt\n');
  });
});

test('interrupting a reviewed-notice replay stops its owned session despite a caller override', async () => {
  const body = reviewedNoticeJourney + '\n## Wait for the interrupt\n\n' + fence('sh', 'sleep 10');
  await withPage(body, async ({ dir, page }) => {
    const env = await fakeReviewedNoticeEnvironment(dir);
    const child = spawn(process.execPath, [runner, '--toolset', 'coordinator', page], {
      env: { ...process.env, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let output = '';
    let signaled = false;
    child.stdout.on('data', (chunk) => {
      output += chunk;
      if (!signaled && /\n==> line \d+ \(Wait for the interrupt\)\n/u.test(output)) {
        signaled = true;
        child.kill('SIGTERM');
      }
    });
    child.stderr.on('data', (chunk) => {
      output += chunk;
    });
    const code = await new Promise((resolvePromise, reject) => {
      child.once('error', reject);
      child.once('close', resolvePromise);
    });
    assert.equal(code, 130, output);
    assert.match(output, /tutorial interrupted/u);
    assert.match(output, /stopped the reviewed-notice tutorial session/u);
    const session = await readFile(env.REVIEWED_NOTICE_TEST_STOP_LOG, 'utf8');
    assert.match(relative(env.TMPDIR, session), /^tutorial-run\.[^/]+\/reader\/tutorial-work\/reviewed-notice$/u);
    assert.equal(await readFile(join(env.REVIEWED_NOTICE_SESSION_DIR, 'session.json'), 'utf8'), 'caller receipt\n');
    assert.deepEqual(await readdir(env.TMPDIR), []);
  });
});

test('a gate of many journeys replays them all without warnings', async () => {
  const pages = {};
  for (let n = 0; n < 12; n += 1) pages[`tutorials/page-${n}`] = 'tutorial_test:\n  toolset: breg\n---\n\n```sh\nbregctl check\n```\n';
  await withGateDocs(pages, async (env) => {
    const { code, output } = await run(['--gate', 'breg'], env);
    assert.equal(code, 0, output);
    assert.match(output, /gate PASS: 12 journeys replayed/u);
    assert.doesNotMatch(output, /Warning/u);
  });
});

test('a gate stops at the first toolset error instead of preparing it for every journey', async () => {
  const pages = {
    'tutorials/one': 'tutorial_test:\n  toolset: breg\n---\n\n```sh\nbregctl check\n```\n',
    'tutorials/two': 'tutorial_test:\n  toolset: breg\n---\n\n```sh\nbregctl check\n```\n',
  };
  await withGateDocs(pages, async (env) => {
    const { code, output } = await run(['--gate', 'breg'], { ...env, BREGCTL_BIN: '' });
    assert.equal(code, 2, output);
    assert.equal(output.match(/set BREG_BIN, BREGCTL_BIN, and RSTACK_BIN, or none of them/gu)?.length, 1, output);
    assert.doesNotMatch(output, /journey tutorials\/two/u);
    assert.doesNotMatch(output, /gate FAIL/u);
  });
});

test('a gate dry run builds nothing and starts nothing', async () => {
  await withGateDocs(GATE_PAGES, async (env) => {
    const bin = join(dirname(env.BREG_BIN), 'fake-bin');
    await mkdir(bin);
    for (const name of ['cargo', 'docker']) {
      await writeFile(join(bin, name), `#!/bin/sh\necho ran >>'${join(bin, 'calls')}'\n`);
      await chmod(join(bin, name), 0o755);
    }
    const { code, output } = await run(['--gate', 'breg', '--dry-run'], { ...env, BREG_BIN: '', BREGCTL_BIN: '', PATH: `${bin}:${process.env.PATH}` });
    assert.equal(code, 0, output);
    assert.equal(existsSync(join(bin, 'calls')), false, output);
  });
});

// A loopback port nothing listens on, for a page to name before its command
// binds it. The kernel gives a listener that asks for any port one from its
// ephemeral range, which starts at 32768 on Linux and higher on macOS, so no
// such listener takes a port below it between this check and the command.
async function freePort() {
  for (;;) {
    const port = randomInt(24_000, 32_768);
    const server = createServer();
    try {
      await new Promise((resolvePromise, reject) => server.once('error', reject).listen(port, '127.0.0.1', resolvePromise));
    } catch (error) {
      if (error.code !== 'EADDRINUSE') throw error;
      continue;
    }
    await new Promise((resolvePromise) => server.close(resolvePromise));
    return port;
  }
}

const alive = (pid) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    if (error.code === 'ESRCH') return false;
    throw error;
  }
};

test('a test-file block writes the whole file where the reader stands', async () => {
  const body =
    '## Write\n\n' +
    fence('sh', 'mkdir -p work/questions\ncd work\necho stale >questions/q.yaml') +
    'Open `questions/q.yaml` and add:\n\n' +
    fence('yaml title="questions/q.yaml" test-file', 'id: q\npurpose: check') +
    fence('sh', 'cat questions/q.yaml') +
    fence('text test-expect', 'id: q\npurpose: check');
  await withPage(body, async ({ page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 0, output);
    assert.match(output, /wrote questions\/q\.yaml/u);
    assert.match(output, /tutorial PASS/u);
    const plan = await run(['--dry-run', page]);
    assert.match(plan.output, /file  line 15 \(Write\): questions\/q\.yaml/u);
  });
});

test('a test-append block adds its lines to the end of the file where the reader stands', async () => {
  const body =
    '## Write\n\n' +
    fence('yaml title="q.yaml" test-file', 'id: q') +
    fence('yaml title="q.yaml" test-append', 'details:') +
    fence('yaml title="q.yaml" test-append', '  purpose: check') +
    fence('sh', 'cat q.yaml') +
    fence('text test-expect', 'id: q\ndetails:\n  purpose: check');
  await withPage(body, async ({ page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 0, output);
    assert.match(output, /appended to q\.yaml/u);
    assert.match(output, /tutorial PASS/u);
    const plan = await run(['--dry-run', page]);
    assert.match(plan.output, /append line 11 \(Write\): q\.yaml/u);
  });
});

test('a test-append block whose file does not exist stops the journey instead of creating it', async () => {
  const body = '## Write\n\n' + fence('yaml title="q.yaml" test-append', 'details:') + fence('sh', 'echo never');
  await withPage(body, async ({ page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 1, output);
    assert.match(output, /the file at line 7 \(Write\) failed/u);
    assert.match(output, /no file to append to: q\.yaml/u);
    assert.doesNotMatch(output, /^never$/mu);
  });
});

test('a test-file block whose directory does not exist stops the journey', async () => {
  const body = '## Write\n\n' + fence('yaml title="missing/q.yaml" test-file', 'id: q') + fence('sh', 'echo never');
  await withPage(body, async ({ page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 1, output);
    assert.match(output, /the file at line 7 \(Write\) failed/u);
    assert.doesNotMatch(output, /^never$/mu);
  });
});

test('a background fence runs until the next one starts or the journey ends, and test-cwd says where a fence runs', async () => {
  const port = await freePort();
  const url = `http://127.0.0.1:${port}/`;
  const serve = `python3 -m http.server ${port} --bind 127.0.0.1`;
  const body =
    '## Serve\n\n' +
    fence('sh', 'mkdir -p site/one site/two other\necho first >site/one/index.html\necho second >site/two/index.html\ncd other') +
    fence(`sh test-background="${url}" test-cwd="site/one"`, serve) +
    fence('sh', `curl -fsS ${url}\npwd | sed 's|.*/||'`) +
    fence('text test-expect', 'first\nother') +
    fence(`sh test-background="${url}" test-cwd="site/two"`, serve) +
    fence('sh test-cwd="site"', `curl -fsS ${url}\npwd | sed 's|.*/||'`) +
    fence('text test-expect', 'second\nsite');
  await withPage(body, async ({ page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 0, output);
    assert.match(output, /tutorial PASS/u);
    await assert.rejects(fetch(url), 'the journey end must stop the background fence');
    const plan = await run(['--dry-run', page]);
    assert.match(plan.output, new RegExp(`run   line 14 \\(Serve\\): ${serve} \\(in site/one, in the background until ${url} answers\\)`, 'u'));
  });
});

test('a background fence a page leaves running is still there for the next page', async () => {
  const port = await freePort();
  const url = `http://127.0.0.1:${port}/`;
  const body =
    '## Serve\n\n' +
    fence('sh', 'mkdir site\necho first >site/index.html') +
    fence(`sh test-background="${url}" test-cwd="site"`, `python3 -m http.server ${port} --bind 127.0.0.1`);
  await withPage(body, async ({ dir, page }) => {
    const second = join(dir, 'second.mdx');
    await writeFile(second, '---\ntitle: s\n---\n\n## Read\n\n' + fence('sh', `curl -fsS ${url}`) + fence('text test-expect', 'first'));
    const { code, output } = await run([page, second]);
    assert.equal(code, 0, output);
    assert.match(output, /tutorial PASS/u);
    assert.match(output, /expect second\.mdx line 11: ok/u);
    await assert.rejects(fetch(url), 'the journey end must stop the background fence');
  });
});

test('a background fence that ends before it is ready stops the journey and shows what it printed', async () => {
  const port = await freePort();
  const body = '## Serve\n\n' + fence(`sh test-background="http://127.0.0.1:${port}/"`, 'echo "port taken" >&2\nfalse') + fence('sh', 'echo never');
  await withPage(body, async ({ page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 1, output);
    assert.match(output, /port taken/u);
    assert.match(output, /the sh fence at line 7 \(Serve\) failed/u);
    assert.doesNotMatch(output, /^never$/mu);
  });
});

test('a background fence is ready only once its URL answers with success', async () => {
  const port = await freePort();
  const url = `http://127.0.0.1:${port}/ready.txt`;
  const body =
    '## Serve\n\n' +
    fence(`sh test-background="${url}"`, `(sleep 1; echo ok >ready.txt) &\nexec python3 -m http.server ${port} --bind 127.0.0.1 2>/dev/null`) +
    fence('sh', 'cat ready.txt') +
    fence('text test-expect', 'ok');
  await withPage(body, async ({ page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 0, output);
    assert.match(output, /tutorial PASS/u);
  });
});

test('a protected background command must refuse the probe, and ordinary commands must accept it', async () => {
  for (const [annotation, first, ready] of [[' test-background-status="401"', 200, 401], ['', 401, 200]]) {
    const port = await freePort();
    const serve = `node -e '
      let first = true;
      require("node:http").createServer((req, res) => {
        if (!first) require("node:fs").writeFileSync("ready", "ok");
        res.writeHead(first ? ${first} : ${ready}).end();
        first = false;
      }).listen(${port}, "127.0.0.1");
    '`;
    const body = fence(`sh test-background="http://127.0.0.1:${port}/"${annotation}`, serve) +
      fence('sh', 'cat ready') + fence('text test-expect', 'ok');
    await withPage(body, async ({ page }) => {
      const { code, output } = await run([page]);
      assert.equal(code, 0, output);
    });
  }
});

test('a background fence that ends is not ready although another service answers its URL', async () => {
  const port = await freePort();
  const stale = createHttpServer((request, response) => response.end('stale'));
  await new Promise((resolvePromise) => stale.listen(port, '127.0.0.1', resolvePromise));
  try {
    const body = '## Serve\n\n' + fence(`sh test-background="http://127.0.0.1:${port}/"`, 'echo "port taken" >&2\nfalse') + fence('sh', 'echo never');
    await withPage(body, async ({ page }) => {
      const { code, output } = await run([page]);
      assert.equal(code, 1, output);
      assert.match(output, /port taken/u);
      assert.match(output, /the sh fence at line 7 \(Serve\) failed/u);
      assert.doesNotMatch(output, /^never$/mu);
    });
  } finally {
    await new Promise((resolvePromise) => stale.close(resolvePromise));
  }
});

test('an expectation on a background fence checks what it printed while it ran', async () => {
  const port = await freePort();
  const url = `http://127.0.0.1:${port}/`;
  const body =
    '## Serve\n\n' +
    fence(`sh test-background="${url}"`, `echo "ready on ${port}"\nexec python3 -m http.server ${port} --bind 127.0.0.1 >/dev/null 2>&1`) +
    fence('text test-expect', 'ready on <port>') +
    fence('sh', `curl -fsS -o /dev/null ${url}`);
  await withPage(body, async ({ page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 0, output);
    assert.match(output, /expect line 12: ok/u);
  });
});

test('a background command that exits on its own before it is stopped fails the journey', async () => {
  const port = await freePort();
  const url = `http://127.0.0.1:${port}/`;
  const serve = `python3 -m http.server ${port} --bind 127.0.0.1`;
  const body =
    '## Serve\n\n' +
    fence(
      `sh test-background="${url}"`,
      `echo "$BASHPID" >group\n${serve} &\nserver=$!\nuntil [ -e stop ]; do sleep 0.1; done\nkill "$server"\nwait "$server" 2>/dev/null || true\necho "the flaky server has exited"`,
    ) +
    fence('sh', ': >stop\nwhile kill -0 "$(cat group)" 2>/dev/null; do sleep 0.1; done\necho after');
  await withPage(body, async ({ page }) => {
    const { code, output } = await run([page]);
    assert.equal(code, 1, output);
    assert.match(output, /the flaky server has exited/u, 'the background command must be named by what it printed');
    assert.match(output, /background command.*exited/isu);
    assert.match(output, /tutorial FAIL/u);
  });
});

test('a journey that ends, passing or failing, leaves no process it started running', async () => {
  const port = await freePort();
  const body = (pids, last) =>
    '## Start\n\n' +
    fence('sh', `sleep 300 &\necho "$!" >>'${pids}'`) +
    fence(`sh test-background="http://127.0.0.1:${port}/"`, `echo "$BASHPID" >>'${pids}'\nexec python3 -m http.server ${port} --bind 127.0.0.1`) +
    fence('sh', last);
  for (const [last, expected] of [['true', 0], ['false', 1]]) {
    await withPage('', async ({ dir, page }) => {
      const pids = join(dir, 'pids');
      await writeFile(page, `---\ntitle: t\n---\n\n${body(pids, last)}`);
      const { code, output } = await run([page]);
      assert.equal(code, expected, output);
      const started = (await readFile(pids, 'utf8')).trim().split('\n').map(Number);
      assert.equal(started.length, 2, output);
      for (const pid of started) assert.equal(alive(pid), false, `process ${pid} outlived the journey\n${output}`);
    });
  }
});

// A wheel holding one package with no dependencies, as the assembled client is.
async function fakeWheel(dir) {
  const wheel = join(dir, 'client.whl');
  await execFileAsync('python3', [
    '-c',
    'import sys, zipfile\nwith zipfile.ZipFile(sys.argv[1], "w") as z: z.writestr("registry_client/__init__.py", "NAME = \\"unpacked\\"\\n")',
    wheel,
  ]);
  return wheel;
}

async function fakeEvidenceBinaries(dir, calls) {
  const env = { RSTACK_BIN: await fakeRstack(dir) };
  for (const [name, variable] of [
    ['evidence', 'EVIDENCE_BIN'],
    ['evidencectl', 'EVIDENCECTL_BIN'],
    ['evidence-oid4vci', 'EVIDENCE_OID4VCI_BIN'],
  ]) {
    await writeFile(join(dir, name), `#!/bin/sh\nprintf '%s %s\\n' ${name} "$*" >>'${calls}'\n`);
    await chmod(join(dir, name), 0o755);
    env[variable] = join(dir, name);
  }
  return env;
}

test('the evidence toolset serves its binaries, the client package, and the FHIR mock, and stops rstack dev runs', async () => {
  const body =
    '## Start\n\n' +
    fence(
      'sh',
      'evidence --version\nrstack dev start .\n"$EVIDENCE_OID4VCI_BIN" --version\n' +
        "python3 - <<'PY'\nimport registry_client\nprint(registry_client.NAME)\nPY\n" +
        'python3 -c "import os, urllib.request; print(urllib.request.urlopen(os.environ[\'FHIR_TUTORIAL_TEST_BASE_URL\'] + \'/healthz\').status)"\n' +
        'tar -tzf evidence-examples.tar.gz | grep -x fhir/.gitignore\n' +
        'mkdir -p -m 700 "$RSTACK_DEV_STATE_DIR/0123abcd0123abcd0123abcd0123abcd"',
    ) +
    fence('text test-expect', 'unpacked\n200\nfhir/.gitignore') +
    fence('sh', 'false');
  await withPage(body, async ({ dir, page }) => {
    const calls = join(dir, 'calls.log');
    const env = await fakeEvidenceBinaries(dir, calls);
    const { code, output } = await run(['--toolset', 'evidence', page], {
      ...env,
      RSTACK_FAKE_CALLS: calls,
      REGISTRY_CLIENT_PY_WHEEL: await fakeWheel(dir),
    });
    assert.equal(code, 1, output);
    const log = (await readFile(calls, 'utf8')).trim().split('\n');
    assert.deepEqual(log, ['evidence --version', 'rstack dev start .', 'evidence-oid4vci --version', 'rstack dev stop 0123abcd0123abcd0123abcd0123abcd']);
    await assert.rejects(fetch('http://127.0.0.1:8003/healthz'), 'the FHIR mock must stop with the journey');
  });
});

for (const annotation of ['test-file', 'test-append']) {
  test(`the evidence toolset supplies the client imported by a ${annotation} program`, async () => {
    const body = '## Request\n\n' +
      (annotation === 'test-append' ? fence('python title="request.py" test-file', '# A saved application.\n') : '') +
      fence(`python title="request.py" ${annotation}`, 'from registry_client import NAME\nprint(NAME)') +
      fence('sh', 'python3 request.py') +
      fence('text test-expect', 'unpacked');
    await withPage(body, async ({ dir, page }) => {
      const { code, output } = await run(['--toolset', 'evidence', page], {
        ...(await fakeEvidenceBinaries(dir, join(dir, 'calls.log'))),
        REGISTRY_CLIENT_PY_WHEEL: await fakeWheel(dir),
      });
      assert.equal(code, 0, output);
      assert.match(output, /tutorial PASS/u);
    });
  });
}

test('the Evidence toolset supplies the native client to a downloaded application', async () => {
  const body = '## Run the application\n\n' +
    fence('sh test-skip="the runner supplies the release wheel"', 'uv pip install "registry-stack-client==<version>"') +
    fence('sh', 'tar -xzf evidence-examples.tar.gz age-check-client\npython3 age-check-client/age_check.py replay');
  await withPage(body, async ({ dir, page }) => {
    const { code, output } = await run(['--toolset', 'evidence', page], {
      ...(await fakeEvidenceBinaries(dir, join(dir, 'calls.log'))),
      REGISTRY_CLIENT_PY_WHEEL: '',
    });
    assert.equal(code, 2, output);
    assert.match(output, /REGISTRY_CLIENT_PY_WHEEL is unset/u);
  });
});

test('the evidence toolset needs the client wheel as an absolute path to a file', async () => {
  await withPage('## A\n\n' + fence('sh', "python3 - <<'PY'\nimport registry_client\nPY"), async ({ dir, page }) => {
    const env = await fakeEvidenceBinaries(dir, join(dir, 'calls.log'));
    for (const [wheel, message] of [
      ['', /REGISTRY_CLIENT_PY_WHEEL is unset: name a client wheel assembled with release\/scripts\/assemble-registry-client-packages\.py/u],
      ['client.whl', /REGISTRY_CLIENT_PY_WHEEL must be an absolute path: client\.whl/u],
      [join(dir, 'missing.whl'), /client wheel not found: \/\S+\/missing\.whl/u],
    ]) {
      const { code, output } = await run(['--toolset', 'evidence', page], { ...env, REGISTRY_CLIENT_PY_WHEEL: wheel });
      assert.equal(code, 2, output);
      assert.match(output, message);
    }
  });
});

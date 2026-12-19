import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { prepareManagedRstack } from '../../../../docs/site/scripts/managed-rstack.mjs';

const launcher = process.env.RSTACK_BIN;
for (const runner of ['waltid-status.sh', 'inji-status.sh']) {
  test(`${runner} isolates issuer, token and stop from a selected release`, {
    skip: !launcher && 'set RSTACK_BIN to the source launcher',
  }, async (t) => {
    const home = mkdtempSync(join(tmpdir(), 'wallet check '));
    t.after(() => rmSync(home, { recursive: true, force: true }));
    const bin = join(home, 'bin');
    mkdirSync(bin);
    function stub(name, body) {
      const path = join(bin, name);
      writeFileSync(path, `#!/usr/bin/env bash\nset -euo pipefail\n${body}\n`, { mode: 0o755 });
      return path;
    }

    // Exercise both entry points offline. Stop just after token dispatch.
    for (const name of ['curl', 'docker', 'openssl', 'python3', 'tar', 'unzip']) stub(name, 'exit 0');
    stub('sha256sum', 'cat >/dev/null');
    stub('jq', 'if [[ $1 == -er ]]; then echo sha512-; else exec "$JQ" "$@"; fi');
    const rstack = stub('rstack', `
[[ $1 == --install-root && $2 == "$HOME"/waltid-status.*/install ]]
[[ -d $2 && -z $(ls -A "$2") ]]
[[ $RSTACK_DEV_STATE_DIR == "$(dirname "$2")/state" ]]
echo "$2" >>"$HOME/roots"
exec "$LAUNCHER" "$@"`);
    const evidence = stub('evidence', 'exit 0');
    const ctl = stub('evidencectl', `
case "$1" in
  init)
    mkdir -p "$2/.generated/secrets"
    printf 'products:\\n  evidence: {}\\n' >"$2/dev.yaml" ;;
  package)
    while [[ $1 != --output ]]; do shift; done
    mkdir -p "$2/bundle"
    touch "$2/runtime.yaml" ;;
  source) echo 'Source mock ready' ;;
  rstack-dev)
    echo "$*" >>"$HOME/calls"
    case "$2" in
      issuer) echo '{"run_id":"fixture","issuer":"fixture","jwks_uri":"fixture"}' ;;
      token) echo '{"credentials":[]}' ;;
      stop) touch "$HOME/stopped" ;;
      *) exit 1 ;;
    esac ;;
  keygen) exit 42 ;;
  *) exit 1 ;;
esac`);
    const { installRoot } = await prepareManagedRstack({
      repoRoot: resolve(import.meta.dirname, '../../../..'), workRoot: home,
      binDir: join(home, '.local/bin'), rstackBin: launcher,
      components: { evidence: { entrypoint: 'evidencectl', binaries: { evidence, evidencectl: ctl } } },
    });
    mkdirSync(join(home, '.local/lib'));
    const selected = join(home, '.local/lib/registrystack');
    renameSync(installRoot, selected);
    symlinkSync(selected, installRoot);
    const env = {
      HOME: home, TMPDIR: home, PATH: `${bin}:${dirname(process.execPath)}:/usr/bin:/bin`,
      EVIDENCE_BIN: evidence, EVIDENCECTL_BIN: ctl, RSTACK_BIN: rstack, LAUNCHER: launcher,
      RSTACK_DEV_STATE_DIR: join(home, 'inherited-state'),
      RSTACK_BREGCTL_BIN: '/bin/false', RSTACK_CASEWORKCTL_BIN: '/bin/false',
      EVIDENCE_STATUS_DATABASE_URL: 'fixture', EVIDENCE_WALLET_COMPAT: '1',
      JQ: spawnSync('which', ['jq'], { encoding: 'utf8' }).stdout.trim(),
    };
    const run = (binary, args, extra) => spawnSync(binary, args, {
      cwd: home, env: { ...env, ...extra }, encoding: 'utf8', timeout: 15000,
    });
    const project = join(home, 'control');
    assert.equal(run(ctl, ['init', project]).status, 0);
    const control = run(launcher, ['dev', 'issuer', '--ttl', '1h', project], {
      RSTACK_EVIDENCE_BIN: evidence, RSTACK_EVIDENCECTL_BIN: ctl,
    });
    assert.notEqual(control.status, 0);
    assert.match(control.stderr, /binary overrides conflict with selected release/);
    const result = run(join(import.meta.dirname, runner), []);
    assert.equal(result.status, 42, result.stderr);
    const roots = readFileSync(join(home, 'roots'), 'utf8').trim().split('\n');
    assert.deepEqual(roots, [roots[0], roots[0], roots[0]]);
    assert.deepEqual(readFileSync(join(home, 'calls'), 'utf8').trim().split('\n'), [
      `rstack-dev issuer --ttl=1h --json -- ${join(dirname(roots[0]), 'project')}`,
      'rstack-dev token --as=caller --json -- fixture',
      'rstack-dev stop --json -- fixture',
    ]);
    assert.equal(readFileSync(join(home, 'stopped'), 'utf8'), '');
  });
}

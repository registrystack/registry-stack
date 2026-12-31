import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const guide = new URL('../src/content/docs/start/flow.mdx', import.meta.url);

// Two checks use identical commands with different expected outcomes. Keep the
// edits in reading order and refuse to overlook a new shell step.
export function extractFlowJourney(page) {
  const lines = [...page.matchAll(/^```(?:bash|sh|xml)\n([\s\S]*?)^```$/gm)]
    .flatMap(([, body]) => body.trim().split('\n')).filter(Boolean);
  function take(type, expected) {
    const text = lines.shift();
    assert.equal(text, expected, 'expected ' + expected);
    return { type, text };
  }
  function mapping(type) {
    const text = lines.shift();
    assert.match(text ?? '', /^<flow:input name="approval" from="[\w.]+"\/>$/, 'expected approval mapping');
    return { type, text };
  }
  take('directory', 'export FLOW_BIN="$HOME/.local/registry-flow/bin"');
  const install = take('install', 'scripts/install-local.sh --only flow-checker --profile dev --install-dir "$FLOW_BIN"');
  take('path', 'export PATH="$FLOW_BIN:$PATH"');
  const steps = [
    install, take('help', 'flow --help'), take('init', 'flow init permits --template permit'),
    take('test', 'flow test permits'), take('inspect', 'flow inspect permits'),
    mapping('break'), take('refusal', 'flow check permits'), mapping('repair'),
    take('check', 'flow check permits'), take('test', 'flow test permits'),
    take('renewal', 'flow test products/flow/examples/renewal'),
  ];
  assert.deepEqual(lines, [], 'unreplayed commands or edits');
  return steps;
}

function run(binary, args, cwd, exit = 0) {
  const result = spawnSync(binary, args, { cwd, encoding: 'utf8' });
  if (result.error) throw result.error;
  assert.equal(result.status, exit, args.join(' ') + '\n' + result.stderr);
  return result;
}

function replay(steps, reader) {
  const input = join(reader, 'permits/processes/issue.bpmn');
  const binDir = join(reader, 'bin');
  const supplied = process.env.FLOW_CHECKER_BIN;
  const binary = supplied ?? join(binDir, 'flow');
  assert.ok(isAbsolute(binary), 'FLOW_CHECKER_BIN must be an absolute executable path');
  for (const { type, text } of steps) {
    if (type === 'install') {
      if (supplied) {
        console.log('Using FLOW_CHECKER_BIN. Installer not exercised.');
      } else {
        const [script, ...args] = text.split(' ');
        run(script, [...args.slice(0, -1), binDir], root);
      }
      continue;
    }
    if (type === 'break' || type === 'repair') {
      const before = steps.find((step) => step.type === (type === 'break' ? 'repair' : 'break')).text;
      const source = readFileSync(input, 'utf8');
      assert.equal(source.split(before).length, 2, 'expected one approval mapping');
      writeFileSync(input, source.replace(before, text));
      continue;
    }
    const cwd = type === 'renewal' || type === 'help' ? root : reader;
    const { stdout, stderr } = run(binary, text.split(' ').slice(1), cwd, type === 'refusal' ? 1 : 0);
    if (type === 'refusal') {
      assert.match(stderr, /flow\.mapping\.origin/);
      assert.match(stderr, /\/issue\/approval/);
      assert.match(stderr, /review\.receipt/);
      continue;
    }
    assert.equal(stderr, '');
    if (type === 'inspect') {
      assert.match(stdout, /issue\.approval/);
      assert.match(stdout, /review\.receipt/);
    }
    if (type === 'test' || type === 'renewal') {
      const endings = type === 'test'
        ? { approved: 'issued', refused: 'refused', missing: 'needs_information', unlisted: 'unlisted', conflict: 'application_changed' }
        : { success: 'done', declined: 'review_rejected' };
      for (const [file, end] of Object.entries(endings)) {
        assert.ok(stdout.includes(file + '.json (simulated) → ' + end), file + ' expected ' + end);
      }
    }
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const steps = extractFlowJourney(readFileSync(guide, 'utf8'));
  if (process.argv[2] === '--dry-run') {
    console.log('Flow tutorial extracted. No commands executed.');
  } else {
    assert.equal(process.argv.length, 2, 'usage: check-flow-tutorial.mjs [--dry-run]');
    const reader = mkdtempSync(join(tmpdir(), 'flow-tutorial-'));
    try {
      replay(steps, reader);
      console.log('Flow permit decisions, mapping refusal, repair and renewal passed.');
    } finally {
      rmSync(reader, { recursive: true, force: true });
    }
  }
}

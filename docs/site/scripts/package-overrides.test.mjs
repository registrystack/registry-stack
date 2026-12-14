import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const docsPackage = JSON.parse(readFileSync(resolve(here, '../package.json'), 'utf8'));
const docsLock = JSON.parse(readFileSync(resolve(here, '../package-lock.json'), 'utf8'));

test('docs dependency tree resolves a patched css-what', () => {
  const installed = docsLock.packages['node_modules/css-what']?.version;
  const selector = docsLock.packages['node_modules/css-select']?.version;
  assert.ok(installed, 'css-what is present in the docs dependency tree');
  assert.ok(Number(selector?.split('.')[0]) >= 7,
    `css-select ${selector} is older than its css-what 8 compatible release`);
  assert.ok(Number(installed.split('.')[0]) >= 8 &&
    (Number(installed.split('.')[0]) > 8 || Number(installed.split('.')[1]) >= 1),
  `css-what ${installed} is older than patched version 8.1.0`);
});

test('direct dependency updates remain installable with tar and yaml overrides', () => {
  const fixture = mkdtempSync(join(tmpdir(), 'registry-docs-overrides-'));
  try {
    for (const [name, version] of [['tar', '7.5.22'], ['yaml', '2.9.1']]) {
      const packageDir = join(fixture, name);
      mkdirSync(packageDir);
      writeFileSync(join(packageDir, 'package.json'), JSON.stringify({ name, version }));
    }
    writeFileSync(join(fixture, 'package.json'), JSON.stringify({
      name: 'registry-docs-overrides-test',
      version: '1.0.0',
      private: true,
      devDependencies: {
        tar: 'file:./tar',
        yaml: 'file:./yaml',
      },
      overrides: {
        tar: docsPackage.overrides.tar,
        yaml: docsPackage.overrides.yaml,
      },
    }));

    const result = spawnSync('npm', [
      'install', '--package-lock-only', '--offline', '--ignore-scripts', '--no-audit', '--no-fund',
    ], { cwd: fixture, encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr || result.error?.message);
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});

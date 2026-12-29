'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { test } = require('node:test');

const packageDir = join(__dirname, '..');

function normalize(loader) {
  const result = spawnSync('npm', ['run', '--silent', 'normalize:loader', '--', loader], {
    cwd: packageDir,
    encoding: 'utf8',
  });
  assert.ifError(result.error);
  assert.equal(result.signal, null);
  return result;
}

function loaderFixture(t, source) {
  const directory = mkdtempSync(join(tmpdir(), 'document-generation-loader-'));
  t.after(() => rmSync(directory, { recursive: true }));
  const loader = join(directory, 'index.js');
  writeFileSync(loader, source);
  return loader;
}

const flavorGuard = "!__napiWasiFlavorRequested || __napiWasiFlavor === 'wasm32-wasi'";
const guardedFallback = `  if (!wasiBindingLoaded && (${flavorGuard})) {`;

test('Document Generation normalizes only the first generated WASI guard and is repeatable', (t) => {
  const source = [
    'let wasiBindingLoaded = false;',
    guardedFallback,
    '    wasiBindingLoaded = true;',
    '  }',
    guardedFallback,
    '    loadFallback();',
    '  }',
    'module.exports.DocumentGenerationClient = nativeBinding.DocumentGenerationClient',
    '',
  ].join('\n');
  const loader = loaderFixture(t, source);
  const expected = Buffer.from(source.replace(guardedFallback, `  if (${flavorGuard}) {`));

  for (let run = 0; run < 2; run++) {
    const result = normalize(loader);
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(readFileSync(loader), expected);
  }
});

test('Document Generation refuses an unexpected generated guard shape without writing the loader', (t) => {
  const source = `${guardedFallback}\n  }\n`;
  const loader = loaderFixture(t, source);
  const result = normalize(loader);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /no longer contains the expected WASI guards/);
  assert.deepEqual(readFileSync(loader), Buffer.from(source));
});

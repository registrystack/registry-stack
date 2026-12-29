'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const namespace = product => product === 'document-generation' ? 'documentGeneration' : product;
const PRODUCTS = ['discovery', 'evidence', 'breg', 'casework', 'notifications', 'booking', 'document-generation', 'documents'];

// Node synthesises the named exports an ESM consumer imports from this CommonJS
// entry point by statically scanning it for individual `exports.<name> =`
// assignments. A single `module.exports = { ... }` object literal defeats that
// scan and leaves `import { breg } from '@registrystack/client-node'` unresolvable,
// so the shape of the assignments is part of the public contract.
test('the public package exposes one namespace per product', () => {
  const source = fs.readFileSync(path.join(__dirname, '..', 'index.js'), 'utf8');
  for (const product of PRODUCTS) {
    assert.match(source, new RegExp(`exports\\.${namespace(product)} = require\\('./${product}/client'\\)`));
  }
});

test('product namespaces do not expose standalone loader diagnostics', () => {
  for (const product of PRODUCTS) {
    const source = fs.readFileSync(path.join(__dirname, '..', product, 'client.js'), 'utf8');
    assert.doesNotMatch(source, /__napiBindingTarget/);
  }
});

test('platform dependencies are bound only when the release package is packed', () => {
  const manifest = require('../package.json');
  assert.equal(manifest.optionalDependencies, undefined);
});

test('every platform package exports each public product addon', () => {
  const vm = require('node:vm');
  for (const platform of ['darwin-arm64', 'linux-arm64-gnu', 'linux-x64-gnu']) {
    const source = fs.readFileSync(path.join(__dirname, '..', 'npm', platform, 'index.js'), 'utf8');
    const module = { exports: {} };
    vm.runInNewContext(source, { module, require: filename => filename });
    assert.deepEqual(Object.keys(module.exports).sort(), PRODUCTS.map(namespace).sort());
    for (const product of PRODUCTS) {
      assert.equal(module.exports[namespace(product)], `./${product}-client.${platform}.node`);
    }
  }
});

test('the local document bindings have distinct package subpaths', () => {
  const manifest = require('../package.json');
  for (const product of ['documents', 'document-generation']) {
    assert.ok(manifest.files.includes(product));
    assert.deepEqual(manifest.exports['./' + product], {
      types: './' + product + '/client.d.ts',
      default: './' + product + '/client.js',
    });
  }
});

test('the native loader maps the Document Generation ID to a separate JavaScript field', () => {
  const vm = require('node:vm');
  const source = fs.readFileSync(path.join(__dirname, '..', 'native.js'), 'utf8');
  const module = { exports: {} };
  const bindings = { documentGeneration: {}, documents: {} };
  vm.runInNewContext(source, {
    module,
    process: { platform: 'linux', arch: 'x64' },
    require: name => name.endsWith('/package.json') ? require('../package.json') : bindings,
  });
  assert.equal(module.exports.load('document-generation'), bindings.documentGeneration);
  assert.equal(module.exports.load('documents'), bindings.documents);
  delete bindings.documentGeneration;
  assert.throws(() => module.exports.load('document-generation'), /does not contain the document-generation binding/);
});

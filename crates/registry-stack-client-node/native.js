'use strict';

const PACKAGE_VERSION = '0.64.0';
const PRODUCTS = new Set(['discovery', 'evidence', 'breg', 'casework', 'notifications', 'booking', 'document-generation', 'documents']);

function target() {
  if (process.platform === 'darwin' && process.arch === 'arm64') return 'darwin-arm64';
  if (process.platform === 'linux' && process.arch === 'arm64') return 'linux-arm64-gnu';
  if (process.platform === 'linux' && process.arch === 'x64') return 'linux-x64-gnu';
  throw new Error(`@registrystack/client-node does not support ${process.platform}-${process.arch}`);
}

function load(product) {
  if (!PRODUCTS.has(product)) throw new Error(`unknown Registry Stack client product: ${product}`);
  const suffix = target();
  const packageName = `@registrystack/client-node-${suffix}`;
  let bindings;
  try {
    bindings = require(packageName);
  } catch (error) {
    error.message = `Unable to load ${packageName}. Reinstall @registrystack/client-node for this platform. ${error.message}`;
    throw error;
  }
  const installedVersion = require(`${packageName}/package.json`).version;
  if (installedVersion !== PACKAGE_VERSION) {
    throw new Error(`Native client package version mismatch: expected ${PACKAGE_VERSION}, got ${installedVersion}`);
  }
  const namespace = product === 'document-generation' ? 'documentGeneration' : product;
  if (!Object.hasOwn(bindings, namespace)) {
    throw new Error(`${packageName} does not contain the ${product} binding`);
  }
  return bindings[namespace];
}

module.exports = { load };

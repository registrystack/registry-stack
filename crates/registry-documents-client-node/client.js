'use strict';

const { types: { isProxy, isSharedArrayBuffer, isUint8Array } } = require('node:util');
const native = require('./index');

class DocumentsClientError extends Error {
  constructor(envelope) {
    super(envelope.message);
    this.name = 'DocumentsClientError';
    this.kind = envelope.kind;
    this.outcomeUnknown = envelope.outcomeUnknown === true;
    for (const field of ['code', 'title', 'detail', 'status', 'traceId', 'currentGeneration', 'transportKind', 'protocolFailure']) {
      if (envelope[field] != null) this[field] = envelope[field];
    }
  }
}

const FALLBACK_MESSAGES = {
  configuration: 'Document Store client configuration is invalid',
  'invalid-request': 'Document Store client arguments are invalid',
  protocol: 'Document Store client failed',
};

function normalized(error, kind) {
  if (error instanceof Error) {
    try {
      const envelope = JSON.parse(error.message);
      if (typeof envelope?.kind === 'string') return new DocumentsClientError(envelope);
    } catch {
      // A conversion failure has no native envelope. Never echo its input.
    }
  }
  return new DocumentsClientError({
    kind, message: FALLBACK_MESSAGES[kind], outcomeUnknown: kind === 'protocol',
  });
}

function text(value) {
  if (typeof value !== 'string' || !value.isWellFormed()) throw new TypeError();
  return value;
}

// Copy data properties only. The sole input array is the reservation's
// document.actions. Passing positional arrays as structs would lose field names.
function record(value) {
  function member(object, key) {
    const descriptor = Object.getOwnPropertyDescriptor(object, key);
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) throw new TypeError();
    return descriptor.value;
  }
  function copy(input, depth, field) {
    // The deepest input is a field of reservation.document.version.
    if (depth > 3 || isProxy(input)) throw new TypeError();
    if (depth > 0) {
      if (typeof input === 'string') return text(input);
      if (typeof input === 'boolean' || Number.isSafeInteger(input)) return input;
    }
    if (field === 'actions' && Array.isArray(input)) {
      if (Reflect.ownKeys(input).length !== input.length + 1) throw new TypeError();
      return Array.from({ length: input.length }, (_, i) => text(member(input, i)));
    }
    if (!input || typeof input !== 'object' || Array.isArray(input)) throw new TypeError();
    const prototype = Object.getPrototypeOf(input);
    if (prototype !== Object.prototype && prototype !== null) throw new TypeError();
    const result = Object.create(null);
    for (const key of Reflect.ownKeys(input)) {
      result[text(key)] = copy(member(input, key), depth + 1, key);
    }
    return result;
  }
  return copy(value, 0);
}

function page(value = {}) { return record(value); }
function state(value) { return value == null ? null : text(value); }

function content(value) {
  if (!isUint8Array(value)) throw new TypeError();
  // Native snapshots before yielding. Read the actual view bounds even if
  // a subclass shadows them. Shared memory needs a copy before native access.
  const view = Uint8Array.prototype;
  const buffer = Reflect.get(view, 'buffer', value);
  if (isSharedArrayBuffer(buffer)) return Buffer.copyBytesFrom(value);
  return Buffer.from(buffer, Reflect.get(view, 'byteOffset', value), Reflect.get(view, 'byteLength', value));
}

class DocumentsClient {
  constructor(config) {
    try {
      this.native = new native.DocumentsClient(record(config));
    } catch (error) {
      throw normalized(error, 'configuration');
    }
  }
}

for (const [method, ...convert] of [
  ['health'],
  ['ready'],
  ['reserveDocument', text, text, record],
  ['listDocuments', text, page],
  ['document', text, text],
  ['uploadContent', text, record, content],
  ['downloadContent', text, text, text, text],
  ['issueGrant', text, text, text, record],
  ['documentGrants', text, text, page],
  ['receivedGrants', text, page],
  ['revokeGrant', text, text],
  ['requestErasure', text, text],
  ['policies', text],
  ['verificationJobs', text, state, page],
  ['verificationJob', text, text],
  ['replayVerificationJob', text, text, text, record],
  ['discardVerificationJob', text, text, text, record],
  ['erasureJobs', text, state, page],
  ['erasureJob', text, text],
  ['replayErasureJob', text, text, text, record],
  ['discardErasureJob', text, text, text, record],
  ['hookDeliveries', text, state, page],
  ['hookDelivery', text, text, text],
  ['replayHookDelivery', text, text, text, text, record],
  ['discardHookDelivery', text, text, text, text, record],
]) {
  DocumentsClient.prototype[method] = async function (...args) {
    let converted;
    try {
      if (args.length > convert.length) throw new TypeError();
      converted = convert.map((convertArgument, index) => convertArgument(args[index]));
    } catch {
      throw normalized(null, 'invalid-request');
    }
    let result;
    try {
      result = this.native[method](...converted);
    } catch (error) {
      throw normalized(error, 'invalid-request');
    }
    try {
      return await result;
    } catch (error) {
      throw normalized(error, 'protocol');
    }
  };
}

module.exports = { DocumentsClient, DocumentsClientError };

'use strict';

const { types: { isProxy, isSharedArrayBuffer } } = require('node:util');
const native = require('./index');
const { addAbortListener } = require('node:events');
const signalAborted = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted').get;

const MAX_JSON_DEPTH = 128;
const MAX_JSON_NODES = 100_000;
const MAX_JSON_STRING_BYTES = 4 * 1024 * 1024;

class BaseRegistryClientError extends Error {
  constructor(envelope) {
    super(envelope.message);
    this.name = 'BaseRegistryClientError';
    this.kind = envelope.kind;
    this.outcomeUnknown = envelope.outcomeUnknown === true;
    const hasFutureProblem = typeof envelope.problemType === 'string';
    if (!hasFutureProblem && envelope.code !== undefined && envelope.code !== null) {
      this.code = envelope.code;
    }
    for (const field of ['refusalCode', 'reasonCode', 'status', 'traceId', 'transportKind', 'tokenKind']) {
      if (envelope[field] !== undefined && envelope[field] !== null) this[field] = envelope[field];
    }
    const structured = ['fieldPath', 'constraint', 'rule', 'fieldRuleConstraint', 'guardReason', 'problemType'];
    if (hasFutureProblem) structured.push('code');
    for (const field of structured) {
      if (envelope[field] !== undefined && envelope[field] !== null) {
        Object.defineProperty(this, field, {
          value: envelope[field],
          configurable: true,
          enumerable: false,
          writable: true,
        });
      }
    }
  }
}


function normalize(error, fallbackKind) {
  if (error instanceof BaseRegistryClientError) return error;
  if (error instanceof Error && typeof error.message === 'string') {
    try {
      const envelope = JSON.parse(error.message);
      if (envelope && typeof envelope === 'object' && typeof envelope.kind === 'string') {
        return new BaseRegistryClientError(envelope);
      }
    } catch {
      // napi argument conversion errors are not mapped Rust error envelopes.
    }
  }
  if (fallbackKind) {
    return new BaseRegistryClientError({
      kind: fallbackKind,
      message: fallbackKind === 'configuration'
        ? 'Base Registry client configuration is invalid'
        : 'Base Registry client arguments are invalid',
    });
  }
  return error;
}

function inputError(kind) {
  return new BaseRegistryClientError({
    kind,
    message: kind === 'configuration'
      ? 'Base Registry client configuration is invalid'
      : 'Base Registry client arguments are invalid',
  });
}

function plainDataObject(value, expectedFields, optionalFields = []) {
  if (value === null || typeof value !== 'object' || Array.isArray(value) || isProxy(value)) {
    throw inputError('invalid-request');
  }
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) throw inputError('invalid-request');
  const keys = Reflect.ownKeys(value);
  if (keys.some((key) => typeof key !== 'string')
    || keys.some((key) => !expectedFields.includes(key) && !optionalFields.includes(key))
    || expectedFields.some((field) => !keys.includes(field))) throw inputError('invalid-request');
  const result = Object.create(null);
  for (const field of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, field);
    if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) {
      throw inputError('invalid-request');
    }
    result[field] = descriptor.value;
  }
  return result;
}

function hookHeaders(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value) || isProxy(value)) {
    throw inputError('invalid-request');
  }
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) throw inputError('invalid-request');
  const keys = Reflect.ownKeys(value);
  if (keys.some((key) => typeof key !== 'string')) {
    throw inputError('invalid-request');
  }
  const result = Object.create(null);
  for (const name of keys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, name);
    if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')
      || typeof descriptor.value !== 'string') throw inputError('invalid-request');
    result[name] = descriptor.value;
  }
  return result;
}

function verifyHookDelivery(value) {
  try {
    const input = plainDataObject(
      value,
      ['headers', 'body', 'key'],
      ['previousKey', 'maxSkewSeconds', 'callerEnforcedFreshness'],
    );
    if (!Buffer.isBuffer(input.body) || !Buffer.isBuffer(input.key)
      || isSharedArrayBuffer(input.body.buffer) || isSharedArrayBuffer(input.key.buffer)
      || (input.previousKey !== undefined && (!Buffer.isBuffer(input.previousKey)
        || isSharedArrayBuffer(input.previousKey.buffer)))
      || (input.maxSkewSeconds !== undefined && !Number.isSafeInteger(input.maxSkewSeconds))
      || (input.callerEnforcedFreshness !== undefined
        && typeof input.callerEnforcedFreshness !== 'boolean')) {
      throw inputError('invalid-request');
    }
    input.headers = hookHeaders(input.headers);
    input.body = Buffer.from(input.body);
    input.key = Buffer.from(input.key);
    if (input.previousKey !== undefined) input.previousKey = Buffer.from(input.previousKey);
    return native.verifyHookDelivery(input);
  } catch (error) {
    throw normalize(error, 'invalid-request');
  }
}

function eventRecordView(argumentsJson) {
  try {
    if (typeof argumentsJson !== 'string') throw inputError('invalid-request');
    return native.eventRecordView(argumentsJson);
  } catch (error) {
    throw normalize(error, 'invalid-request');
  }
}

function chargeString(value, budget, kind) {
  budget.stringBytes += Buffer.byteLength(value, 'utf8');
  if (budget.stringBytes > MAX_JSON_STRING_BYTES) throw inputError(kind);
}

function cloneJson(value, budget, depth, kind) {
  if (depth > MAX_JSON_DEPTH) throw inputError(kind);
  budget.nodes += 1;
  if (budget.nodes > MAX_JSON_NODES) throw inputError(kind);
  if (value === null || typeof value === 'boolean') return value;
  if (typeof value === 'string') {
    chargeString(value, budget, kind);
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)
      || (Number.isInteger(value) && !Number.isSafeInteger(value))) throw inputError(kind);
    return value;
  }
  if (value === undefined || typeof value !== 'object' || isProxy(value)) throw inputError(kind);

  const prototype = Object.getPrototypeOf(value);
  const array = Array.isArray(value);
  if (array ? prototype !== Array.prototype : prototype !== Object.prototype && prototype !== null) {
    throw inputError(kind);
  }
  if (budget.active.has(value)) throw inputError(kind);
  budget.active.add(value);
  try {
    const keys = Reflect.ownKeys(value);
    if (keys.some((key) => typeof key === 'symbol')) throw inputError(kind);
    if (array) {
      if (value.length + budget.nodes > MAX_JSON_NODES) throw inputError(kind);
      const clone = new Array(value.length);
      let count = 0;
      for (const key of keys) {
        const descriptor = Object.getOwnPropertyDescriptor(value, key);
        if (!descriptor || !Object.hasOwn(descriptor, 'value')) throw inputError(kind);
        if (key === 'length') continue;
        chargeString(key, budget, kind);
        const index = Number(key);
        if (!descriptor.enumerable || !Number.isInteger(index) || index < 0
          || index >= value.length || String(index) !== key) throw inputError(kind);
        clone[index] = cloneJson(descriptor.value, budget, depth + 1, kind);
        count += 1;
      }
      if (count !== value.length) throw inputError(kind);
      return clone;
    }
    const clone = Object.create(null);
    for (const key of keys) {
      chargeString(key, budget, kind);
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!descriptor || !Object.hasOwn(descriptor, 'value')) throw inputError(kind);
      if (!descriptor.enumerable) continue;
      clone[key] = cloneJson(descriptor.value, budget, depth + 1, kind);
    }
    return clone;
  } finally {
    budget.active.delete(value);
  }
}

function sanitizeArguments(args, jsonIndexes, requiredIndexes) {
  const budget = { nodes: 0, stringBytes: 0, active: new WeakSet() };
  return args.map((value, index) => {
    if (!jsonIndexes.has(index)) return value;
    if (value === undefined || value === null) {
      if (requiredIndexes.has(index)) throw inputError('invalid-request');
      return value;
    }
    return cloneJson(value, budget, 0, 'invalid-request');
  });
}

// Arity before the optional invocation control. Wire/query objects remain JSON-only.
const cancellableReads = Object.freeze({
  "registryMetadata": 1,
  "registryContract": 1,
  "recordSchema": 2,
  "recordRevisions": 3,
  "getRecordRevision": 4,
  "eventRecordCreationRevision": 3,
  "getRecord": 3,
  "getRecords": 4,
  "listRecords": 2,
  "continueList": 1,
  "getRecordJson": 3,
  "getRecordsJson": 4,
  "listRecordsJson": 2,
  "continueListJson": 1,
  "lookupRecord": 4,
  "lookupRecordJson": 4,
  "getProposal": 2,
  "readProposal": 1,
  "readProposalSubmission": 2,
  "listProposals": 2,
  "listProposalsJson": 2,
  "readProposalReviewById": 2,
  "readProposalReviewStatus": 1,
  "readProposalReviewStatusWithProgress": 1,
  "readProposalReviewContext": 1,
  "readProposalReviewContextBatch": 2,
  "actionAvailability": 3,
  "actionAvailabilityJson": 3
});

function readSignal(request) {
  if (request === undefined) return undefined;
  if (request === null || typeof request !== 'object' || isProxy(request)) throw inputError('invalid-request');
  const fields = Reflect.ownKeys(request);
  const options = plainDataObject(request, fields.length === 0 ? [] : ['signal']);
  if (options.signal === undefined) return undefined;
  // Invoke the built-in brand check, never a caller-supplied getter or reason.
  if (isProxy(options.signal)) throw inputError('invalid-request');
  try { signalAborted.call(options.signal); }
  catch { throw inputError('invalid-request'); }
  return options.signal;
}

function wrapAsync(name, jsonIndexes = [], requiredIndexes = []) {
  const original = native.BaseRegistryClient.prototype[name];
  native.BaseRegistryClient.prototype[name] = function (...args) {
    let listener;
    try {
      const sanitized = sanitizeArguments(args, new Set(jsonIndexes), new Set(requiredIndexes));
      const arity = cancellableReads[name];
      if (arity !== undefined) {
        const signal = readSignal(args[arity]);
        sanitized[arity] = undefined;
        if (signal !== undefined) {
          const cancellation = new native.ReadCancellation();
          if (signalAborted.call(signal)) cancellation.cancel();
          else listener = addAbortListener(signal, () => cancellation.cancel());
          sanitized[arity] = cancellation;
        }
      }
      const result = original.apply(this, sanitized).catch((error) => { throw normalize(error); });
      return listener ? result.finally(() => listener[Symbol.dispose]()) : result;
    } catch (error) {
      listener?.[Symbol.dispose]();
      throw normalize(error, 'invalid-request');
    }
  };
}

for (const [method, jsonIndexes, requiredIndexes] of [
  ['health'], ['ready'], ['openapi'], ['registryMetadata'], ['registryContract'], ['recordSchema'],
  ['statisticsLive'], ['statisticsExact'], ['statisticsReleases'], ['statisticsReleaseDefinitions'], ['statisticsLatestRelease'],
  ['statisticsReleaseVersion'], ['statisticsReleaseSeries'], ['statisticsRead', [0], [0]], ['statisticsBatchRead', [0], [0]],
  ['statisticsPublish'], ['statisticsReleaseDryRun'],
  ['statisticsWithdraw'],
  ['recordRevisions'], ['getRecordRevision', [3]], ['eventRecordCreationRevision'],
  ['getRecord', [2]], ['getRecords', [1], [1]], ['listRecords', [1]], ['continueList', [0], [0]],
  ['getGeoJsonRecord', [2]], ['listGeoJsonRecords', [1]], ['continueGeoJsonList', [0], [0]],
  ['listCurrentRecords', [1]], ['continueCurrentList', [0], [0]],
  ['listRecordsAsOf', [1], [1]], ['continueAsOfList', [0], [0]],
  ['listSnapshotRecords', [1]], ['continueSnapshotList', [0], [0]],
  ['listRelationshipRecords', [3]], ['continueRelationshipList', [0], [0]],
  ['lookupRecord', [2, 3]], ['createRecord', [1], [1]],
  ['actionTargetConditions', [1], [1]], ['actionAvailability', [2], [2]],
  ['invokeAction', [1], [1]],
  ['executeRecoveredAction'], ['executeRecoveredProposalStart'], ['executeRecoveredCreate'],
  ['patchRecord', [3], [3]], ['batchRecords', [1], [1]], ['tombstoneRecord'],
  ['startProposal', [1], [1]], ['readProposal'], ['readProposalSubmission'], ['getProposal'], ['listProposals', [1], [1]], ['executeProposal'], ['listProposalsJson'],
  ['downloadProposalAttachment'], ['uploadProposalAttachment'], ['deleteProposalAttachment'],
  ['answerProposalAsk'],
  ['sendProposalMessage'], ['listProposalMessages'], ['markProposalMessagesRead'],
  ['sendProposalMessageFromReview'], ['listProposalMessagesFromReview'], ['markProposalMessagesReadFromReview'],
  ['addProposalFormEntry'], ['addProposalAddition'], ['downloadProposalAddition'],
  ['downloadRecordAttachment'],
  ['readProposalReviewStatus'], ['readProposalReviewStatusWithProgress'], ['readProposalReviewContext'],
  ['readProposalReviewContextBatch', [1], [1]],
  ['readProposalReviewById'], ['downloadProposalReviewDocument', [1], [1]],
  ['getRecordJson', [2]], ['getRecordsJson', [1], [1]], ['listRecordsJson', [1]], ['continueListJson', [0], [0]],
  ['getGeoJsonRecordJson', [2]], ['listGeoJsonRecordsJson', [1]],
  ['continueGeoJsonListJson', [0], [0]],
  ['listCurrentRecordsJson', [1]], ['continueCurrentListJson', [0], [0]],
  ['listRecordsAsOfJson', [1], [1]], ['continueAsOfListJson', [0], [0]],
  ['listSnapshotRecordsJson', [1]], ['continueSnapshotListJson', [0], [0]],
  ['listRelationshipRecordsJson', [3]], ['continueRelationshipListJson', [0], [0]],
  ['lookupRecordJson', [3]], ['createRecordJson'], ['patchRecordJson'],
  ['actionTargetConditionsJson'], ['actionAvailabilityJson'], ['invokeActionJson'],
  ['batchRecordsJson'], ['tombstoneRecordJson'],
  ['executeRecoveredActionJson'], ['executeRecoveredCreateJson'],
  ['createIngestionRun', [1], [1]], ['listIngestionRuns', [1]],
  ['readIngestionRun'], ['submitIngestionChunk'], ['cancelIngestionRun'],
]) wrapAsync(method, jsonIndexes, requiredIndexes);

for (const [method, jsonIndexes, requiredIndexes] of [
  ['prepareAction', [1], [1]], ['prepareActionJson'],
  ['recoverAction', [2], [2]], ['recoverActionJson'],
  ['prepareCreate', [1], [1]], ['prepareCreateJson'], ['recoverCreate'],
  ['prepareProposal', [2], [2]], ['prepareProposalJson'], ['recoverProposal'],
]) {
  const original = native.BaseRegistryClient.prototype[method];
  native.BaseRegistryClient.prototype[method] = function (...args) {
    try {
      return original.apply(this, sanitizeArguments(
        args, new Set(jsonIndexes), new Set(requiredIndexes),
      ));
    } catch (error) {
      throw normalize(error, 'invalid-request');
    }
  };
}

function preparedClass(Class, label) {
  Object.defineProperty(Class.prototype, Symbol.for('nodejs.util.inspect.custom'), {
    value() { return `${label}(<redacted>)`; },
  });
  Object.defineProperty(Class.prototype, 'toString', {
    value() { return `${label}(<redacted>)`; },
  });
  const Facade = function () {
    throw new TypeError(`${label} has no public constructor`);
  };
  Object.defineProperties(Facade, {
    name: { value: label },
    fromBytes: {
      value(bytes) {
        try {
          if (!Buffer.isBuffer(bytes)) throw inputError('invalid-request');
          return Class.fromBytes(bytes);
        } catch (error) {
          throw normalize(error, 'invalid-request');
        }
      },
    },
    [Symbol.hasInstance]: {
      value(value) { return value instanceof Class; },
    },
  });
  Facade.prototype = Class.prototype;
  return Facade;
}

const BRegPreparedAction = preparedClass(native.BRegPreparedAction, 'BRegPreparedAction');
const BRegPreparedCreate = preparedClass(native.BRegPreparedCreate, 'BRegPreparedCreate');
const BRegPreparedProposal = preparedClass(native.BRegPreparedProposal, 'BRegPreparedProposal');

for (const name of [
  'selectCreate', 'selectPatch',
  'selectAction', 'selectTombstone', 'selectBatch', 'selectProposals', 'selectProposalGet',
  'selectProposalReviewContext', 'selectProposalReviewStatus', 'eventRecordDescriptor',
]) {
  const original = native.BRegMetadata.prototype[name];
  native.BRegMetadata.prototype[name] = function (...args) {
    try {
      return original.apply(this, args);
    } catch (error) {
      throw normalize(error, 'invalid-request');
    }
  };
}

function encodeIngestionChunk(chunkIndex, items, prefixDigest) {
  try {
    if (!Number.isSafeInteger(chunkIndex)) throw inputError('invalid-request');
    const sanitized = sanitizeArguments(
      [chunkIndex, items, prefixDigest], new Set([1]), new Set([1]),
    );
    return native.encodeIngestionChunk(...sanitized);
  } catch (error) {
    throw normalize(error, 'invalid-request');
  }
}

// napi truncates a fractional JavaScript number into the i64 chunk index, so
// the exact chunk-bound protocol checks integrality before it reaches Rust.
const ingestionChunkReceipt = native.BaseRegistryClient.prototype.ingestionChunkReceipt;
native.BaseRegistryClient.prototype.ingestionChunkReceipt = function (...args) {
  try {
    if (!Number.isSafeInteger(args[2])) throw inputError('invalid-request');
    return ingestionChunkReceipt.apply(this, args).catch((error) => { throw normalize(error); });
  } catch (error) {
    throw normalize(error, 'invalid-request');
  }
};

const ingestionPrefixDigestUpdate = native.BRegIngestionPrefixDigest.prototype.update;
native.BRegIngestionPrefixDigest.prototype.update = function (data) {
  try {
    if (!Buffer.isBuffer(data) || isSharedArrayBuffer(data.buffer)) {
      throw inputError('invalid-request');
    }
    return ingestionPrefixDigestUpdate.call(this, data);
  } catch (error) {
    throw normalize(error, 'invalid-request');
  }
};

class BaseRegistryClient extends native.BaseRegistryClient {
  constructor(config) {
    try {
      super(cloneJson(config, { nodes: 0, stringBytes: 0, active: new WeakSet() }, 0, 'configuration'));
    } catch (error) {
      throw normalize(error, 'configuration');
    }
  }
}

class PrivateKeyJwt {
  #native;
  constructor(config) {
    try { this.#native = new native.PrivateKeyJwt(cloneJson(config, { nodes: 0, stringBytes: 0, active: new WeakSet() }, 0, 'configuration')); }
    catch (error) { throw normalize(error, 'configuration'); }
  }
  async exchange(subjectToken) {
    try { return await this.#native.exchange(subjectToken); }
    catch (error) { throw normalize(error, 'token'); }
  }
  async bearerToken() {
    try { return await this.#native.bearerToken(); }
    catch (error) { throw normalize(error, 'token'); }
  }
}

module.exports = {
  verifyHookDelivery,
  eventRecordView,
  PrivateKeyJwt,
  BaseRegistryClient,
  BaseRegistryClientError,
  BRegMetadata: native.BRegMetadata,
  BRegCreateBinding: native.BRegCreateBinding,
  BRegPatchBinding: native.BRegPatchBinding,
  BRegProposal: native.BRegProposal,
  BRegProposalCollection: native.BRegProposalCollection,
  BRegProposalGetBinding: native.BRegProposalGetBinding,
  BRegProposalReviewBinding: native.BRegProposalReviewBinding,
  BRegActionBinding: native.BRegActionBinding,
  BRegActionTargetConditions: native.BRegActionTargetConditions,
  BRegTombstoneBinding: native.BRegTombstoneBinding,
  BRegBatchBinding: native.BRegBatchBinding,
  BRegPreparedAction,
  BRegPreparedCreate,
  BRegPreparedProposal,
  BRegRecoveredAction: native.BRegRecoveredAction,
  BRegRecoveredCreate: native.BRegRecoveredCreate,
  BRegIngestionChunk: native.BRegIngestionChunk,
  BRegIngestionPrefixDigest: native.BRegIngestionPrefixDigest,
  encodeIngestionChunk,
  STATISTICS_TOTAL_TABLE: '_total',
};

'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { after, before, test } = require('node:test');

const {
  BaseRegistryClient,
  BaseRegistryClientError,
  BRegIngestionChunk,
  BRegIngestionPrefixDigest,
  encodeIngestionChunk,
} = require('..');

const TRACE_ID = '4bf92f3577b34da6a3ce929d0e0e4736';
const TRACEPARENT = `00-${TRACE_ID}-00f067aa0ba902b7-01`;
const RUN_ID = '00000000-0000-4000-8000-000000000001';
const INPUT_DIGEST = 'a'.repeat(64);
const PREFIX_DIGEST = 'b'.repeat(64);
const CHUNK_DIGEST = 'afd0c674539faef83a50823a16f6d14567ba387026fc7decfd70959d0f8d4655';
const EMPTY_PREFIX_DIGEST = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
const ITEMS = [{ operation: 'create', data: { label: 'Example Ltd' } }];

function runWire(overrides = {}) {
  return {
    runId: RUN_ID,
    status: 'open',
    blockedReason: null,
    recordType: 'people',
    operation: 'create',
    profileId: 'importer.v1',
    packageRevision: 'revision-1',
    schemaFingerprint: 'fingerprint-1',
    inputDigest: INPUT_DIGEST,
    inputLength: 4321,
    itemCount: 10,
    chunkCount: 3,
    chunkAlgorithmVersion: 'greedy-canonical-http-batch-v1',
    maximumItems: 100,
    maximumBytes: 1048576,
    nextChunkIndex: 0,
    committedItems: 0,
    committedPrefixDigest: EMPTY_PREFIX_DIGEST,
    lastAttempt: null,
    createdAt: '2026-09-19T00:00:00Z',
    updatedAt: '2026-09-19T00:01:00Z',
    complete: false,
    ...overrides,
  };
}

function receiptWire() {
  return {
    chunkIndex: 0,
    digest: CHUNK_DIGEST,
    replayed: false,
    erased: false,
    batch: {
      snapshot: 'breg1_00000000-0000-4000-8000-000000000002',
      results: [{ operation: 'create', record: { recordId: RUN_ID, revisionId: '9007199254740993', domainData: { label: 'Example Ltd' } }, etag: '"breg-record-v1-abcdef012345"' }],
    },
  };
}

const receiptBytes = readFileSync(join(__dirname, '../../registry-breg-client/tests/fixtures/ordinary-ingestion-receipt.json'));
const malformedReceipts = {
  duplicate: receiptBytes.toString().replace('"marker": 1', '"marker": 1, "marker": 2'),
  missing: receiptBytes.toString().replace('"erased": false,', ''),
  missingrevision: receiptBytes.toString().replace('"revisionId": "9007199254740993",', ''),
  mistyped: receiptBytes.toString().replace('"replayed": true', '"replayed": "true"'),
};

let server;
let baseUrl;
const seen = [];

before(async () => {
  server = http.createServer((request, response) => {
    const chunks = [];
    request.on('data', (chunk) => chunks.push(chunk));
    request.on('end', () => {
      const body = Buffer.concat(chunks).toString();
      // The fixture mounts the API under a /tenant base path; recorded URLs
      // are relative to that base, like the assertions that read them.
      seen.push({ url: request.url.replace(/^\/tenant/, ''), method: request.method, contentType: request.headers['content-type'], accessReasons: request.headersDistinct['registry-access-reason'], body });
      const path = request.url.split('?')[0];
      const answerBytes = (status, bytes, mediaType = 'application/json') => {
        response.setHeader('traceparent', TRACEPARENT);
        response.setHeader('content-type', mediaType);
        response.setHeader('cache-control', 'no-store');
        response.setHeader('vary', 'authorization, accept');
        response.statusCode = status;
        response.end(bytes);
      };
      const answer = (status, document) => {
        answerBytes(status, JSON.stringify(document));
      };
      if (request.method === 'POST' && path.endsWith('/v1/records/people/ingestion-runs')) {
        return answer(201, { run: runWire() });
      }
      if (request.method === 'GET' && path.includes('/chunks/0/receipt')) {
        const profile = new URL(request.url, 'http://localhost').searchParams.get('accessProfile');
        return answerBytes(200, malformedReceipts[profile] ?? receiptBytes);
      }
      if (request.method === 'GET' && /ingestion-runs\/[0-9a-f-]+$/.test(path)) {
        return answer(200, { run: runWire({ status: 'cancelled', nextChunkIndex: 1 }) });
      }
      if (request.method === 'GET' && path.includes('/chunks/1/receipt')) {
        response.setHeader('traceparent', TRACEPARENT);
        response.setHeader('content-type', 'application/problem+json');
        response.setHeader('cache-control', 'no-store');
        response.statusCode = 410;
        return response.end(JSON.stringify({
          type: 'https://id.registrystack.org/problems/registry-breg/ingestion/receipt-erased',
          title: 'Gone',
          status: 410,
          detail: 'The stored receipt of the chunk was erased.',
          code: 'ingestion.receipt-erased',
          traceId: TRACE_ID,
        }));
      }
      if (request.method === 'GET' && path.includes('/ingestion-runs')) {
        return answer(200, { runs: [runWire()], hasMore: false, nextCursor: null });
      }
      if (request.method === 'POST' && path.endsWith('/chunks')) {
        if (new URL(request.url, 'http://localhost').searchParams.get('accessProfile') === 'refused.v1') {
          return answerBytes(400, JSON.stringify({
            type: 'https://id.registrystack.org/problems/registry-breg/request/invalid',
            title: 'Bad Request',
            status: 400,
            detail: 'The ingestion request body is invalid.',
            code: 'request.invalid',
            fieldPath: '/prefixDigest',
            traceId: TRACE_ID,
          }), 'application/problem+json');
        }
        const run = JSON.stringify(runWire({ committedItems: 1, nextChunkIndex: 1 }));
        return answerBytes(200, `{"run":${run},"receipt":${receiptBytes}}`);
      }
      if (request.method === 'POST' && path.endsWith('/cancel')) {
        return answer(200, { run: runWire({ status: 'cancelled' }) });
      }
      response.statusCode = 404;
      response.end('{}');
    });
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  baseUrl = `http://127.0.0.1:${server.address().port}/tenant`;
});

after(async () => {
  await new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
});

test('the prefix digest accumulator follows the Rust empty-input base and raw bytes', () => {
  const digest = new BRegIngestionPrefixDigest();
  assert.equal(digest.digest(), EMPTY_PREFIX_DIGEST);
  digest.update(Buffer.from('abc'));
  assert.equal(digest.digest(), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  digest.update(Buffer.from('def'));
  assert.equal(digest.digest(), crypto.createHash('sha256').update('abcdef').digest('hex'));
  const fresh = new BRegIngestionPrefixDigest();
  assert.equal(fresh.digest(), EMPTY_PREFIX_DIGEST);
});

test('encodeIngestionChunk derives the chunk digest in Rust', () => {
  const chunk = encodeIngestionChunk(2, ITEMS, PREFIX_DIGEST);
  assert.ok(chunk instanceof BRegIngestionChunk);
  assert.equal(chunk.chunkIndex, 2);
  assert.equal(chunk.itemCount, 1);
  assert.equal(chunk.digest, CHUNK_DIGEST);
  assert.equal(chunk.prefixDigest, PREFIX_DIGEST);
});

test('encodeIngestionChunk refuses broken planning inputs without echoing values', () => {
  assert.throws(() => encodeIngestionChunk(0, [], PREFIX_DIGEST), (error) => (
    error instanceof BaseRegistryClientError && error.kind === 'invalid-request'
  ));
  assert.throws(() => encodeIngestionChunk(0, ['not-an-object'], PREFIX_DIGEST), (error) => (
    error instanceof BaseRegistryClientError && error.kind === 'invalid-request'
  ));
  assert.throws(() => encodeIngestionChunk(0, ITEMS, 'not-a-digest'), (error) => (
    error instanceof BaseRegistryClientError
    && error.kind === 'invalid-request'
    && !error.message.includes('not-a-digest')
  ));
});

test('a chunk index that is not a whole number in the safe range is refused', async () => {
  const client = new BaseRegistryClient({ baseUrl });
  const before = seen.length;
  const refused = (error) => (
    error instanceof BaseRegistryClientError
    && error.kind === 'invalid-request'
    && error.message.includes('chunkIndex must be a non-negative safe integer')
  );
  // An integer conversion would read 1.5 as chunk 1 and NaN as chunk 0.
  for (const index of [-1, 1.5, 2 ** 53, NaN, Infinity]) {
    assert.throws(() => encodeIngestionChunk(index, ITEMS, PREFIX_DIGEST), refused, `${index}`);
    await assert.rejects(client.ingestionChunkReceipt('people', RUN_ID, index, 'importer.v1'), refused, `${index}`);
  }
  assert.equal(seen.length, before);
});

test('createIngestionRun announces the exact run binding under its profile', async () => {
  const client = new BaseRegistryClient({ baseUrl });
  const outcome = await client.createIngestionRun('people', {
    operation: 'create',
    profileId: 'importer.v1',
    packageRevision: 'revision-1',
    schemaFingerprint: 'fingerprint-1',
    inputDigest: INPUT_DIGEST,
    inputLength: 4321,
    itemCount: 10,
    chunkCount: 3,
    chunkAlgorithmVersion: 'greedy-canonical-http-batch-v1',
  });
  assert.equal(outcome.kind, 'complete');
  assert.equal(outcome.traceId, TRACE_ID);
  assert.equal(outcome.value.runId, RUN_ID);
  assert.equal(outcome.value.status, 'open');
  assert.equal(outcome.value.itemCount, 10);
  assert.equal(outcome.value.complete, false);
  // The run request names the profile, and the exchange selects it.
  assert.equal(seen.at(-1).url, '/v1/records/people/ingestion-runs?accessProfile=importer.v1');
  const announcement = JSON.parse(seen.at(-1).body);
  assert.deepEqual(announcement, {
    operation: 'create',
    profileId: 'importer.v1',
    packageRevision: 'revision-1',
    schemaFingerprint: 'fingerprint-1',
    inputDigest: INPUT_DIGEST,
    inputLength: 4321,
    itemCount: 10,
    chunkCount: 3,
    chunkAlgorithmVersion: 'greedy-canonical-http-batch-v1',
  });
  assert.equal(seen.at(-1).contentType, 'application/json');
});

test('createIngestionRun refuses unsupported, missing, and broken fields', async () => {
  const client = new BaseRegistryClient({ baseUrl });
  const valid = {
    operation: 'create',
    profileId: 'importer.v1',
    packageRevision: 'revision-1',
    schemaFingerprint: 'fingerprint-1',
    inputDigest: INPUT_DIGEST,
    inputLength: 4321,
    itemCount: 10,
    chunkCount: 3,
    chunkAlgorithmVersion: 'greedy-canonical-http-batch-v1',
  };
  await assert.rejects(client.createIngestionRun('people', { ...valid, extra: 1 }), (error) => (
    error instanceof BaseRegistryClientError && error.kind === 'invalid-request'
  ));
  const missingItemCount = { ...valid };
  delete missingItemCount.itemCount;
  await assert.rejects(client.createIngestionRun('people', missingItemCount), (error) => (
    error instanceof BaseRegistryClientError && error.kind === 'invalid-request'
  ));
  await assert.rejects(client.createIngestionRun('people', { ...valid, operation: 'delete' }), (error) => (
    error instanceof BaseRegistryClientError && error.kind === 'invalid-request'
  ));
  await assert.rejects(client.createIngestionRun('people', { ...valid, inputDigest: 'aaaa' }), (error) => (
    error instanceof BaseRegistryClientError && error.kind === 'invalid-request'
  ));
  await assert.rejects(client.createIngestionRun('people', { ...valid, chunkAlgorithmVersion: 'greedy-canonical-http-batch-v2' }), (error) => (
    error instanceof BaseRegistryClientError && error.kind === 'invalid-request'
  ));
});

test('listIngestionRuns sends contract filters in order and returns the page', async () => {
  const client = new BaseRegistryClient({ baseUrl });
  const outcome = await client.listIngestionRuns('people', {
    accessProfile: 'importer.v1',
    limit: 25,
    cursor: RUN_ID,
    status: 'open',
    inputDigest: INPUT_DIGEST,
  });
  assert.equal(outcome.value.runs.length, 1);
  assert.equal(outcome.value.runs[0].runId, RUN_ID);
  assert.equal(outcome.value.hasMore, false);
  assert.equal(outcome.value.nextCursor, null);
  const query = new URLSearchParams(seen.at(-1).url.split('?')[1]);
  assert.deepEqual([...query.keys()], ['accessProfile', 'limit', 'cursor', 'status', 'inputDigest']);
  assert.equal(query.get('accessProfile'), 'importer.v1');
  assert.equal(query.get('status'), 'open');
  assert.equal(query.get('inputDigest'), INPUT_DIGEST);

  await assert.rejects(client.listIngestionRuns('people', { status: 'archived' }), (error) => (
    error instanceof BaseRegistryClientError && error.kind === 'invalid-request'
  ));
  await assert.rejects(client.listIngestionRuns('people', { limit: 0 }), (error) => (
    error instanceof BaseRegistryClientError && error.kind === 'invalid-request'
  ));
  await assert.rejects(client.listIngestionRuns('people', { inputDigest: 'xyz' }), (error) => (
    error instanceof BaseRegistryClientError && error.kind === 'invalid-request'
  ));
  // The engine parses the cursor pair as a canonical run id, so a cursor it
  // could never issue is refused before it is sent.
  await assert.rejects(client.listIngestionRuns('people', { cursor: 'cursor+/=' }), (error) => (
    error instanceof BaseRegistryClientError && error.kind === 'invalid-request'
  ));
  await assert.rejects(client.listIngestionRuns('people', { after: RUN_ID }), (error) => (
    error instanceof BaseRegistryClientError && error.kind === 'invalid-request'
      && error.message.includes('cursor')
  ));
  await assert.rejects(client.listIngestionRuns('people', { accessProfile: 'x\n' }), (error) => (
    error instanceof BaseRegistryClientError && error.kind === 'invalid-request'
  ));
  const unfiltered = await client.listIngestionRuns('people');
  assert.equal(unfiltered.value.runs.length, 1);
  assert.equal(seen.at(-1).url, '/v1/records/people/ingestion-runs');
});

test('readIngestionRun and cancelIngestionRun address one run', async () => {
  const client = new BaseRegistryClient({ baseUrl });
  const read = await client.readIngestionRun('people', RUN_ID);
  assert.equal(read.value.status, 'cancelled');
  assert.equal(seen.at(-1).url, `/v1/records/people/ingestion-runs/${RUN_ID}`);
  const profiled = await client.readIngestionRun('people', RUN_ID, 'importer.v1');
  assert.equal(profiled.value.status, 'cancelled');
  assert.equal(seen.at(-1).url, `/v1/records/people/ingestion-runs/${RUN_ID}?accessProfile=importer.v1`);
  await assert.rejects(client.readIngestionRun('people', 'not-a-uuid'), (error) => (
    error instanceof BaseRegistryClientError && error.kind === 'invalid-request'
  ));

  const cancelled = await client.cancelIngestionRun('people', RUN_ID);
  assert.equal(cancelled.value.status, 'cancelled');
  const bare = seen.at(-1);
  assert.equal(bare.url, `/v1/records/people/ingestion-runs/${RUN_ID}/cancel`);
  assert.equal(bare.body, '');
  assert.equal(bare.contentType, undefined);
  const cancelledAgain = await client.cancelIngestionRun('people', RUN_ID, 'importer.v1');
  assert.equal(cancelledAgain.value.status, 'cancelled');
  assert.equal(seen.at(-1).url, `/v1/records/people/ingestion-runs/${RUN_ID}/cancel?accessProfile=importer.v1`);
  assert.equal(seen.at(-1).body, '');
  assert.equal(seen.at(-1).contentType, undefined);
});

test('submitIngestionChunk sends the encoded chunk under the run profile', async () => {
  const client = new BaseRegistryClient({ baseUrl });
  const chunk = encodeIngestionChunk(0, ITEMS, PREFIX_DIGEST);
  const outcome = await client.submitIngestionChunk('people', RUN_ID, chunk, 'importer.v1');
  assert.equal(outcome.kind, 'complete');
  assert.equal(outcome.value.run.committedItems, 1);
  assert.equal(outcome.value.receipt.chunkIndex, 0);
  assert.equal(outcome.value.receipt.digest, CHUNK_DIGEST);
  assert.deepEqual(outcome.value.receipt, { ...receiptWire(), replayed: true });
  assert.equal(seen.at(-1).url, `/v1/records/people/ingestion-runs/${RUN_ID}/chunks?accessProfile=importer.v1`);
  assert.deepEqual(JSON.parse(seen.at(-1).body), {
    chunkIndex: 0,
    items: ITEMS,
    digest: chunk.digest,
    prefixDigest: PREFIX_DIGEST,
  });
  await assert.rejects(
    client.submitIngestionChunk('people', RUN_ID, chunk, 'Invalid Profile'),
    (error) => error instanceof BaseRegistryClientError && error.kind === 'invalid-request',
  );
});

test('submitIngestionChunk retains the fixed request Problem location', async () => {
  const client = new BaseRegistryClient({ baseUrl });
  const chunk = encodeIngestionChunk(0, ITEMS, PREFIX_DIGEST);
  await assert.rejects(client.submitIngestionChunk('people', RUN_ID, chunk, 'refused.v1'), (error) => {
    assert.ok(error instanceof BaseRegistryClientError);
    assert.equal(error.kind, 'problem');
    assert.equal(error.code, 'request.invalid');
    assert.equal(error.status, 400);
    assert.equal(error.fieldPath, '/prefixDigest');
    assert.equal(error.traceId, TRACE_ID);
    return true;
  });
});

test('ingestionChunkReceipt reads one retained receipt and reports an erased one', async () => {
  const client = new BaseRegistryClient({ baseUrl });
  const before = seen.length;
  const retained = await client.ingestionChunkReceipt('people', RUN_ID, 0, 'importer.v1');
  const expected = { ...receiptWire(), replayed: true };
  assert.deepEqual(retained.value, expected);
  assert.equal(retained.value.replayed, true);
  assert.equal(retained.value.batch.results.length, 1);
  assert.equal(seen.at(-1).url, `/v1/records/people/ingestion-runs/${RUN_ID}/chunks/0/receipt?accessProfile=importer.v1`);
  await assert.rejects(client.ingestionChunkReceipt('people', RUN_ID, 1, 'importer.v1'), (error) => (
    error instanceof BaseRegistryClientError
    && error.kind === 'problem'
    && error.code === 'ingestion.receipt-erased'
    && error.status === 410
  ));
  for (const profile of Object.keys(malformedReceipts)) {
    await assert.rejects(client.ingestionChunkReceipt('people', RUN_ID, 0, profile), (error) => (
      error instanceof BaseRegistryClientError && error.kind === 'protocol'
    ));
  }
  const chunks = `/v1/records/people/ingestion-runs/${RUN_ID}/chunks`;
  assert.deepEqual(seen.slice(before).map(request => request.url), [
    `${chunks}/0/receipt?accessProfile=importer.v1`,
    `${chunks}/1/receipt?accessProfile=importer.v1`,
    ...Object.keys(malformedReceipts).map(profile => `${chunks}/0/receipt?accessProfile=${profile}`),
  ]);
});

test('each ingestion exchange sends only its explicit reason header', async () => {
  const client = new BaseRegistryClient({ baseUrl });
  const reason = ' Synthetic review é 🧭 ';
  const encoded = Buffer.from(reason, 'utf8').toString('base64url');
  const announcement = {
    operation: 'create',
    profileId: 'importer.v1',
    packageRevision: 'revision-1',
    schemaFingerprint: 'fingerprint-1',
    inputDigest: INPUT_DIGEST,
    inputLength: 4321,
    itemCount: 10,
    chunkCount: 3,
    chunkAlgorithmVersion: 'greedy-canonical-http-batch-v1',
  };
  const chunk = encodeIngestionChunk(0, ITEMS, PREFIX_DIGEST);
  await client.createIngestionRun('people', announcement, reason);
  await client.listIngestionRuns('people', null, reason);
  await client.readIngestionRun('people', RUN_ID, null, reason);
  await client.submitIngestionChunk('people', RUN_ID, chunk, 'importer.v1', reason);
  await client.ingestionChunkReceipt('people', RUN_ID, 0, 'importer.v1', reason);
  await client.cancelIngestionRun('people', RUN_ID, null, reason);
  for (const request of seen.slice(-6)) {
    assert.deepEqual(request.accessReasons, [encoded]);
    for (const canary of [reason, encoded]) {
      assert.ok(!request.url.includes(canary));
      assert.ok(!request.body.includes(canary));
    }
  }
  await client.listIngestionRuns('people');
  assert.equal(seen.at(-1).accessReasons, undefined);

  const before = seen.length;
  const invalid = 'synthetic\nprivate';
  await assert.rejects(client.listIngestionRuns('people', null, invalid), (error) => (
    error instanceof BaseRegistryClientError
    && error.kind === 'invalid-request'
    && !error.message.includes('private')
    && !error.message.includes(Buffer.from(invalid).toString('base64url'))
  ));
  for (const malformed of ['canary\uD800', '\uDC00canary']) {
    await assert.rejects(async () => client.listIngestionRuns('people', null, malformed), (error) => (
      error instanceof BaseRegistryClientError
      && error.kind === 'invalid-request'
      && !error.message.includes('canary')
    ));
  }
  assert.equal(seen.length, before);
});

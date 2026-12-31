'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { inspect } = require('node:util');
const { createHash } = require('node:crypto');
const { DocumentsClient, DocumentsClientError } = require('..');

test('credentials and deployment details stay out of client diagnostics', () => {
  const client = new DocumentsClient({ baseUrl: 'https://private.example.org/site' });
  assert.doesNotMatch(inspect(client) + JSON.stringify(client), /private\.example/);
  assert.throws(() => new DocumentsClient({ baseUrl: 'private configuration' }), (error) => {
    assert.ok(error instanceof DocumentsClientError);
    assert.equal(error.kind, 'configuration');
    assert.doesNotMatch(inspect(error), /private configuration/);
    return true;
  });
});

const traceId = '0af7651916cd43dd8448eb211c80319c';
const documentId = '6f1c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d';
const versionId = '7a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d';
const id = '9c4d5e6f-7a8b-4c3d-8e4f-5a6b7c8d9e0f';
const now = '2026-10-22T08:00:00Z';
const later = '2026-10-23T08:00:00Z';
const mediaType = 'application/pdf';
const bytes = Buffer.from([37, 80, 68, 70, 0, 255, 128]);
const expectedDigest = 'sha256:' + createHash('sha256').update(bytes).digest('hex');
const reserve = {
  policyId: 'certificate', custodian: { subject: 'citizen-0001' }, label: 'Certificate',
  mediaType, expectedDigest, length: bytes.length,
};
const version = {
  id: versionId, status: 'awaiting-content', mediaType, expectedDigest,
  length: bytes.length, reservedAt: now,
};
const reservation = {
  document: {
    id: documentId, custodian: reserve.custodian, version, actions: [], label: reserve.label,
    policy: { id: reserve.policyId, version: '1', digest: 'sha256:' + 'a'.repeat(64) },
  },
  uploadPath: '/v1/uploads/8b3c4d5e-6f7a-4b2c-9d3e-4f5a6b7c8d9e/content',
  uploadExpiresAt: later,
};
const pending = { ...reservation.document, version: { ...version, status: 'pending', finalizedAt: now } };
const ready = {
  ...pending, version: { ...pending.version, status: 'ready' },
  actions: ['download', 'share', 'revoke-share', 'list-shares', 'request-erasure'],
};
const grantee = { issuer: 'https://people.example.org', subject: 'clerk-0001', kind: 'human' };
const issue = { versionId, grantee, expiryHours: 24 };
const grant = { id, documentId, versionId, grantee, state: 'active', issuedAt: now, expiresAt: later };
const action = { expectedGeneration: 1, reasonCode: 'dependency-restored', operatorReference: 'OPS-1042' };

async function serve(t, answers, options = {}) {
  const requests = [];
  const server = http.createServer(async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    const { method, url, headers } = request;
    const [body, status = 200, type = 'application/json', extraHeaders] = answers[requests.length] ?? [null, 500];
    requests.push({ method, url, headers, body: Buffer.concat(chunks) });
    response.writeHead(status, {
      ...extraHeaders,
      'content-type': type,
      traceparent: '00-' + traceId + '-b7ad6b7169203331-01',
    });
    response.end(Buffer.isBuffer(body) ? body : JSON.stringify(body));
  });
  await new Promise((resolve, reject) => server.on('error', reject).listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const baseUrl = 'http://127.0.0.1:' + server.address().port + '/store/';
  return { client: new DocumentsClient({ baseUrl, ...options }), requests };
}

test('issuer, holder and recipient each make one exchange under their own token per operation', async (t) => {
  const policies = { items: [{
    id: reserve.policyId, version: '1', label: reserve.label, maximumDocumentBytes: 1024,
    allowedContentTypes: [mediaType], grantExpiryHours: 24, maximumGrantExpiryHours: 48,
  }] };
  const revoked = { ...grant, state: 'revoked', revokedAt: later };
  const erasing = { ...ready, version: { ...ready.version, status: 'erasure-pending' }, actions: ['list-shares'] };
  const { client, requests } = await serve(t, [
    [{}], [{}], [policies], [reservation, 201], [pending], [{ items: [ready], nextCursor: 'opaque' }],
    [ready], [grant, 201], [{ items: [grant] }], [{ items: [grant] }], [bytes, 200, mediaType],
    [revoked], [erasing],
  ]);
  assert.deepEqual(await client.health(), { kind: 'complete', value: null, traceId });
  assert.equal((await client.ready()).value, null);
  assert.deepEqual((await client.policies('issuer')).value, policies);
  const reserved = await client.reserveDocument('issuer', 'reserve-1', reserve);
  assert.deepEqual(reserved.value, reservation);
  const padded = new Uint8Array(bytes.length + 2);
  padded.set(bytes, 1);
  const upload = client.uploadContent('issuer', reserved.value, padded.subarray(1, -1));
  padded.fill(1);
  assert.deepEqual((await upload).value, pending);
  const list = await client.listDocuments('holder', { cursor: 'a&b', limit: 1 });
  assert.deepEqual(list.value, { items: [ready], nextCursor: 'opaque' });
  const view = (await client.document('holder', list.value.items[0].id)).value;
  assert.deepEqual(view, ready);
  assert.deepEqual((await client.issueGrant('holder', 'grant-1', view.id, issue)).value, grant);
  assert.deepEqual((await client.documentGrants('holder', view.id)).value, { items: [grant] });
  const [received] = (await client.receivedGrants('recipient')).value.items;
  assert.deepEqual(received, grant);
  const downloaded = await client.downloadContent('recipient', received.documentId, received.versionId, expectedDigest);
  assert.deepEqual(downloaded, { kind: 'complete', value: { mediaType, bytes }, traceId });
  assert.deepEqual((await client.revokeGrant('holder', grant.id)).value, revoked);
  assert.deepEqual((await client.requestErasure('holder', view.id)).value, erasing);

  assert.deepEqual(requests.map(({ method, url, headers }) => [
    method, url, headers.authorization, headers['idempotency-key'],
  ]), [
    ['GET', '/store/health', undefined, undefined],
    ['GET', '/store/ready', undefined, undefined],
    ['GET', '/store/v1/document-policies', 'Bearer issuer', undefined],
    ['POST', '/store/v1/documents', 'Bearer issuer', 'reserve-1'],
    ['PUT', '/store' + reservation.uploadPath, 'Bearer issuer', undefined],
    ['GET', '/store/v1/documents?cursor=a%26b&limit=1', 'Bearer holder', undefined],
    ['GET', '/store/v1/documents/' + documentId, 'Bearer holder', undefined],
    ['POST', '/store/v1/documents/' + documentId + '/grants', 'Bearer holder', 'grant-1'],
    ['GET', '/store/v1/documents/' + documentId + '/grants', 'Bearer holder', undefined],
    ['GET', '/store/v1/document-grants', 'Bearer recipient', undefined],
    ['GET', '/store/v1/documents/' + documentId + '/versions/' + versionId + '/content', 'Bearer recipient', undefined],
    ['DELETE', '/store/v1/document-grants/' + grant.id, 'Bearer holder', undefined],
    ['POST', '/store/v1/documents/' + documentId + '/erasure', 'Bearer holder', undefined],
  ]);
  assert.deepEqual(JSON.parse(requests[3].body), reserve);
  assert.equal(requests[4].headers['content-type'], mediaType);
  assert.deepEqual(requests[4].body, bytes);
  assert.deepEqual(JSON.parse(requests[7].body), issue);
  assert.doesNotMatch(inspect(client) + JSON.stringify(client), /issuer|holder|recipient|citizen-0001/);
});

test('operator lists, reads and actions preserve the filter, identifiers, key and generation', async (t) => {
  const eventId = '1d2e3f40-5a6b-4c7d-8e9f-0a1b2c3d4e5f';
  const deliveryId = 'document-ready';
  const work = { policyId: 'certificate', state: 'dead-lettered', generation: 1, attempt: 3, updatedAt: now };
  const job = { ...work, versionId, documentId };
  const hook = {
    ...work, eventId, deliveryId, hookId: deliveryId, trigger: 'document-version.ready',
    destinationId: 'owning-system-events', createdAt: now,
  };
  const refused = {
    type: 'https://id.registrystack.org/problems/registry-documents/operator/erasure-discard-refused',
    code: 'operator.erasure-discard-refused', status: 409, title: 'Erasure discard refused', traceId,
    detail: 'An owed erasure is never abandoned, so an erasure job cannot be discarded. Replay the job once the storage answers, or pause erasure while it does not.',
  };
  const replayedJob = { ...job, state: 'pending', generation: 2 };
  const discardedJob = { ...job, state: 'expired' };
  const replayed = { ...hook, state: 'pending', generation: 2 };
  const { client, requests } = await serve(t, [
    [{ items: [job] }], [job], [{ items: [{ ...job, dueAt: later }] }], [job],
    [{ items: [hook] }], [hook], [replayed], [{ ...hook, state: 'expired' }],
    [replayedJob], [discardedJob], [{ ...replayedJob, dueAt: later }], [refused, 409, 'application/problem+json'],
  ]);
  assert.deepEqual((await client.verificationJobs('operator', 'dead-lettered', { limit: 2 })).value.items, [job]);
  assert.deepEqual((await client.verificationJob('operator', versionId)).value, job);
  assert.equal((await client.erasureJobs('operator')).value.items[0].dueAt, later);
  assert.deepEqual((await client.erasureJob('operator', versionId)).value, job);
  assert.deepEqual((await client.hookDeliveries('operator')).value.items, [hook]);
  assert.deepEqual((await client.hookDelivery('operator', eventId, deliveryId)).value, hook);
  const result = await client.replayHookDelivery('operator', 'replay-1', eventId, deliveryId, action);
  assert.deepEqual(result.value, replayed);
  const incident = { ...action, reasonCode: 'incident' };
  const discarded = await client.discardHookDelivery('operator', 'discard-1', eventId, deliveryId, incident);
  assert.equal(discarded.value.state, 'expired');
  assert.deepEqual((await client.replayVerificationJob('operator', 'replay-2', versionId, action)).value, replayedJob);
  assert.deepEqual((await client.discardVerificationJob('operator', 'discard-2', versionId, incident)).value, discardedJob);
  assert.equal((await client.replayErasureJob('operator', 'replay-3', versionId, action)).value.dueAt, later);
  await assert.rejects(client.discardErasureJob('operator', 'discard-3', versionId, incident),
    failure({ kind: 'problem', code: refused.code, outcomeUnknown: false }));
  assert.deepEqual(requests.map((request) => request.url), [
    '/store/v1/operator/verification-jobs?limit=2&state=dead-lettered',
    '/store/v1/operator/verification-jobs/' + versionId,
    '/store/v1/operator/erasure-jobs',
    '/store/v1/operator/erasure-jobs/' + versionId,
    '/store/v1/operator/hook-deliveries',
    '/store/v1/operator/hook-deliveries/' + eventId + '/' + deliveryId,
    '/store/v1/operator/hook-deliveries/' + eventId + '/' + deliveryId + '/replay',
    '/store/v1/operator/hook-deliveries/' + eventId + '/' + deliveryId + '/discard',
    '/store/v1/operator/verification-jobs/' + versionId + '/replay',
    '/store/v1/operator/verification-jobs/' + versionId + '/discard',
    '/store/v1/operator/erasure-jobs/' + versionId + '/replay',
    '/store/v1/operator/erasure-jobs/' + versionId + '/discard',
  ]);
  assert.deepEqual(requests.slice(6).map(({ method, headers, body }) => [
    method, headers['idempotency-key'], JSON.parse(body),
  ]), [
    ['POST', 'replay-1', action], ['POST', 'discard-1', incident],
    ['POST', 'replay-2', action], ['POST', 'discard-2', incident],
    ['POST', 'replay-3', action], ['POST', 'discard-3', incident],
  ]);
});

function failure(expected) {
  return (error) => {
    assert.ok(error instanceof DocumentsClientError);
    for (const [key, value] of Object.entries(expected)) assert.equal(error[key], value, key);
    assert.doesNotMatch(inspect(error) + JSON.stringify(error), /private-|\/store\/|citizen-0001/);
    return true;
  };
}

test('bad arguments fail without opening an exchange or evaluating getters', async (t) => {
  const { client, requests } = await serve(t, []);
  let read = false;
  const token = 'private-token';
  const cyclic = {};
  cyclic.document = cyclic;
  for (const call of [
    () => client.reserveDocument(token, '', reserve),
    () => client.reserveDocument(token, 'key', { ...reserve, party: null }),
    () => client.reserveDocument(token, 'key', { ...reserve, length: 2 ** 53 }),
    () => client.reserveDocument(token, 'key', { ...reserve, get label() { read = true; return 'private-label'; } }),
    () => client.issueGrant(token, 'key', documentId, { ...issue, grantee: ['private-user', 'human'] }),
    () => client.document(token, '../private-id'),
    () => client.listDocuments(token, { limit: 101 }),
    () => client.listDocuments(token, { cursor: 'private-cursor', unknown: true }),
    () => client.uploadContent(token, { ...reservation, uploadPath: 'https://private-host/' }, bytes),
    () => client.uploadContent(token, cyclic, bytes),
    () => client.uploadContent(token, reservation, bytes.subarray(1)),
    () => client.uploadContent(token, reservation, 'private-content'),
    () => client.downloadContent(token, documentId, versionId, 'private-digest'),
    () => client.erasureJobs(token, 'private-state'),
    () => client.replayVerificationJob(token, 'key', versionId, { ...action, expectedGeneration: 0 }),
  ]) {
    await assert.rejects(async () => call(), failure({ kind: 'invalid-request', outcomeUnknown: false }));
  }
  assert.equal(read, false);
  assert.deepEqual(requests, []);
});

test('typed refusals preserve concealment and generation without disclosing untrusted details', async (t) => {
  const base = 'https://id.registrystack.org/problems/registry-documents/';
  const concealed = {
    type: base + 'resource/not-found', title: 'Not found', status: 404, code: 'resource.not-found', traceId,
    detail: 'The requested resource does not exist or is not available to the caller.',
  };
  const conflict = {
    type: base + 'operator/generation-mismatch', title: 'Generation mismatch', status: 409,
    code: 'operator.generation-mismatch', traceId, currentGeneration: 4,
    detail: 'The item is no longer at the generation the request names. Read the item, then act on its currentGeneration if it still needs it.',
  };
  const issuerUnknown = {
    type: base + 'document-grant/issuer-unknown', title: 'Recipient issuer unknown', status: 422,
    code: 'document-grant.issuer-unknown', traceId,
    detail: 'The grant names a recipient at an issuer this deployment accepts no sign-in from. Nobody could open the document with it.',
  };
  const type = 'application/problem+json';
  const { client, requests } = await serve(t, [
    [{ ...concealed, detail: 'private-detail' }, 404, type], [conflict, 409, type], [issuerUnknown, 422, type],
    [{ ...concealed, type: base + 'private-type' }, 404, type],
    [Buffer.from('private-document'), 200, mediaType], [{ private: 'private-response' }, 201],
  ]);
  await assert.rejects(client.document('private-token', documentId), failure({
    kind: 'problem', status: 404, code: concealed.code, detail: concealed.detail, traceId, outcomeUnknown: false,
  }));
  await assert.rejects(client.replayErasureJob('operator', 'key', versionId, action), failure({
    kind: 'problem', code: conflict.code, currentGeneration: 4, outcomeUnknown: false,
  }));
  await assert.rejects(client.issueGrant('holder', 'grant', documentId, issue), failure({
    kind: 'problem', status: 422, code: issuerUnknown.code, detail: issuerUnknown.detail, outcomeUnknown: false,
  }));
  await assert.rejects(client.document('private-token', documentId), failure({
    kind: 'protocol', protocolFailure: 'problem', outcomeUnknown: true,
  }));
  await assert.rejects(client.downloadContent('private-token', documentId, versionId, expectedDigest), failure({
    kind: 'protocol', protocolFailure: 'content-digest', outcomeUnknown: true, bytes: undefined, value: undefined,
  }));
  await assert.rejects(client.reserveDocument('private-token', 'private-key', reserve), failure({
    kind: 'protocol', protocolFailure: 'body', outcomeUnknown: true,
  }));
  assert.equal(requests.length, 6);
});

test('the configured download ceiling is enforced before content is released', async (t) => {
  const { client } = await serve(t, [[bytes, 200, mediaType]], { maximumDownloadBytes: bytes.length - 1 });
  await assert.rejects(client.downloadContent('private-token', documentId, versionId, expectedDigest), failure({
    kind: 'transport', transportKind: 'response-too-large', outcomeUnknown: true, value: undefined,
  }));
});

test('a development peer requires explicit opt-in', async (t) => {
  const reply = [{}, 200, 'application/json', { 'registry-posture': 'development' }];
  const strict = await serve(t, [reply]);
  await assert.rejects(strict.client.health(), failure({ kind: 'development-peer', outcomeUnknown: true }));
  const local = await serve(t, [reply], { refuseDevelopmentPeer: false });
  assert.equal((await local.client.health()).traceId, traceId);
});

test('the public wrapper covers every native operation', () => {
  const methods = (client) => Object.getOwnPropertyNames(client.prototype).sort();
  assert.deepEqual(methods(DocumentsClient), methods(require('../index').DocumentsClient));
});

test('the client can send a Buffer subarray and preserve a party reservation', async (t) => {
  const party = 'ab5d6e7f-8b9c-4d5e-9f60-1a2b3c4d5e6f';
  const reserved = { ...reservation, document: { ...reservation.document, party } };
  const { client, requests } = await serve(t, [[reserved, 201], [{ ...pending, party }]]);
  const result = await client.reserveDocument('issuer', 'key', { ...reserve, party });
  assert.equal(result.value.document.party, party);
  assert.equal(JSON.parse(requests[0].body).party, party);
  const buffer = Buffer.concat([Buffer.from('private-'), bytes]).subarray(8);
  const sent = client.uploadContent('issuer', result.value, buffer);
  buffer.fill(0);
  assert.equal((await sent).value.party, party);
  assert.deepEqual(requests[1].body, bytes);
});

test('the native snapshot sees the exact view, copying shared memory first', async () => {
  const client = new DocumentsClient({ baseUrl: 'https://example.org' });
  for (const store of [new ArrayBuffer(16), new SharedArrayBuffer(16)]) {
    const view = new Uint8Array(store, 3, bytes.length);
    view.set(bytes);
    for (const key of ['buffer', 'byteOffset', 'byteLength', 'length']) {
      Object.defineProperty(view, key, { get() { throw new Error('shadowed ' + key); } });
    }
    let received;
    client.native = { uploadContent(_token, _reservation, buffer) { received = buffer; } };
    await client.uploadContent('issuer', reservation, view);
    assert.deepEqual(received, bytes);
    if (store instanceof SharedArrayBuffer) assert.ok(received.buffer instanceof ArrayBuffer);
    else assert.equal(received.buffer, store);
  }
});

test('configuration and argument errors identify the check without exposing inputs', async (t) => {
  function reason(kind, pattern) {
    return (error) => {
      failure({ kind, outcomeUnknown: false })(error);
      assert.match(error.message, pattern);
      assert.match(error.detail, pattern);
      return true;
    };
  }
  assert.throws(() => new DocumentsClient({
    baseUrl: 'https://private-host.example.org', maximumDownloadBytes: 0,
  }), reason('configuration', /download byte bound/));
  const { client, requests } = await serve(t, []);
  await assert.rejects(client.document('private-token', 'private-id'), reason('invalid-request', /document identifier/));
  await assert.rejects(client.reserveDocument('private-token', 'private-key with spaces', reserve),
    reason('invalid-request', /idempotency key/));
  for (const reasonCode of ['incident', 'other']) {
    await assert.rejects(client.replayVerificationJob('private-token', 'private-key', versionId,
      { reasonCode, expectedGeneration: 1 }), reason('invalid-request', /operatorReference/));
  }
  assert.deepEqual(requests, []);
});

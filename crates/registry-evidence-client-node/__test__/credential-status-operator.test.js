'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const { EvidenceClient, EvidenceClientError } = require('..');
const { startStubServer } = require('./helpers/stub-server');

const GOLDEN_JWKS = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', 'tests', 'fixtures', 'jwks.json'), 'utf8'),
);
const ENTRY = 'AAAAAAAAAAAAAAAAAAAAAA/7';
const TRACE_ID = '4bf92f3577b34da6a3ce929d0e0e4736';
const CHANGE = { entry: ENTRY, caseReference: 'CASE-1', reason: 'lost-device' };

function clientAgainst(stub) {
  return new EvidenceClient({
    baseUrl: stub.baseUrl,
    trustedJwks: GOLDEN_JWKS,
    revokedKeyIds: [],
    token: { static: 'operator-test-token' },
  });
}

function json(res, status, body, contentType = 'application/json') {
  res.writeHead(status, { 'content-type': contentType });
  res.end(JSON.stringify(body));
}

test('each change sends the caller key and body to its route and returns the report', async () => {
  const routes = {};
  for (const [route, action] of [
    ['suspensions', 'suspend'],
    ['revocations', 'revoke'],
    ['reinstatements', 'reinstate'],
  ]) {
    routes[`POST /v1/operator/credential-status/${route}`] = (req, res) =>
      json(res, 200, { action, matched: 1, changed: 1, unchanged: 0, refused: {} });
  }
  const stub = await startStubServer(routes);
  try {
    const client = clientAgainst(stub);
    assert.deepEqual(await client.suspendStatusEntry('key-1', CHANGE), {
      action: 'suspend', matched: 1, changed: 1, unchanged: 0, refused: {},
    });
    assert.equal((await client.revokeStatusEntry('key-2', CHANGE)).action, 'revoke');
    assert.equal((await client.reinstateStatusEntry('key-3', CHANGE)).action, 'reinstate');
    assert.equal(stub.requests.length, 3);
    for (const [index, request] of stub.requests.entries()) {
      assert.equal(request.headers['idempotency-key'], `key-${index + 1}`);
      assert.equal(request.headers.authorization, 'Bearer operator-test-token');
      assert.deepEqual(JSON.parse(request.body.toString('utf8')), CHANGE);
    }
  } finally {
    await stub.close();
  }
});

test('invalid inputs reject before any request and repeat no value', async () => {
  const stub = await startStubServer({});
  try {
    const client = clientAgainst(stub);
    for (const [key, change] of [
      ['', CHANGE],
      ['a b', CHANGE],
      ['key', { ...CHANGE, entry: 'short/1' }],
      ['key', { ...CHANGE, caseReference: 'CASE\nSECRET' }],
      ['key', { ...CHANGE, reason: 'Not A Category' }],
      ['key', { ...CHANGE, selector: 'givenName=Canary' }],
      ['key', { entry: ENTRY, reason: 'lost-device' }],
    ]) {
      await assert.rejects(client.suspendStatusEntry(key, change), (error) => {
        assert.ok(error instanceof EvidenceClientError);
        assert.equal(error.kind, 'configuration');
        assert.ok(!error.message.includes('SECRET'));
        assert.ok(!error.message.includes('Canary'));
        return true;
      });
    }
    for (const [cursor, limit] of [['', undefined], [undefined, 0], [undefined, 101], [undefined, 2.5]]) {
      await assert.rejects(client.pendingReinstatements(cursor, limit), (error) => {
        assert.ok(error instanceof EvidenceClientError);
        return true;
      });
    }
    assert.equal(stub.requests.length, 0);
  } finally {
    await stub.close();
  }
});

test('the pending list sends the caller cursor and limit', async () => {
  const item = {
    entry: ENTRY,
    requirement: 'urn:example:requirement',
    sourceRevision: 3,
    observedAt: '2026-01-01T00:00:00Z',
  };
  const stub = await startStubServer({
    'GET /v1/operator/credential-status/pending': (req, res) =>
      json(res, 200, { items: [item], nextCursor: 'next-1' }),
    'GET /v1/operator/credential-status/pending?cursor=next-1&limit=2': (req, res) =>
      json(res, 200, { items: [item] }),
  });
  try {
    const client = clientAgainst(stub);
    const first = await client.pendingReinstatements();
    assert.equal(first.nextCursor, 'next-1');
    const second = await client.pendingReinstatements('next-1', 2);
    assert.deepEqual(second, { items: [item] });
  } finally {
    await stub.close();
  }
});

test('a conflict rejects as an invalid request with its code and is sent once', async () => {
  const stub = await startStubServer({
    'POST /v1/operator/credential-status/suspensions': (req, res) =>
      json(
        res,
        409,
        {
          type: 'https://id.registrystack.org/problems/registry-evidence/idempotency/key-reused',
          title: 'Idempotency key was reused',
          status: 409,
          detail: 'the idempotency key names another request',
          code: 'idempotency.key-reused',
          traceId: TRACE_ID,
        },
        'application/problem+json',
      ),
  });
  try {
    await assert.rejects(clientAgainst(stub).suspendStatusEntry('key-1', CHANGE), (error) => {
      assert.ok(error instanceof EvidenceClientError);
      assert.equal(error.kind, 'invalid-request');
      assert.equal(error.status, 409);
      assert.equal(error.code, 'idempotency.key-reused');
      return true;
    });
    assert.equal(stub.requests.length, 1);
  } finally {
    await stub.close();
  }
});

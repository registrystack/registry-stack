// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

import { exchange, portalCheckout, ready, relay, start } from './payment-native-support.mjs';

test('checkout rechecks the signed-in person and current bill on every visit', async () => {
  const bill = { billId: 'bill-one', billVersion: 1 };
  const application = { citizen: 'owner', representatives: new Set(['delegate']), bill, collectionId: 'collection-one' };
  let calls = 0;
  const read = async (id, input) => {
    assert.equal(id, application.collectionId);
    assert.deepEqual(input, bill);
    calls += 1;
    return { ...bill, collectionId: 'collection-one' };
  };
  await portalCheckout(application, 'owner', bill, read);
  await portalCheckout(application, 'delegate', bill, read);
  await assert.rejects(portalCheckout(application, 'owner', bill,
    async () => ({ ...bill, collectionId: 'other-collection' })), /binding changed/);
  application.representatives.clear();
  await assert.rejects(portalCheckout(application, 'delegate', bill, read), /not visible/);
  await assert.rejects(portalCheckout(application, 'stranger', bill, read), /not visible/);
  await assert.rejects(portalCheckout(application, 'owner', { ...bill, billVersion: 2 }, read), /not visible/);
  await assert.rejects(portalCheckout(application, 'owner', { ...bill, billId: 'another' }, read), /not visible/);
  assert.equal(calls, 2);
});

async function listen(server) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${server.address().port}`;
}

async function close(server) {
  server.closeAllConnections();
  await new Promise((resolve) => server.close(resolve));
}

test('exchange rejects a substituted route that escapes loopback before fetch', async () => {
  const originalFetch = globalThis.fetch;
  let fetches = 0;
  globalThis.fetch = async () => {
    fetches += 1;
    return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } });
  };
  try {
    for (const destination of [
      'http://127.0.0.1:4321@203.0.113.1/probe',
      'http://localhost:4321/probe',
      'https://127.0.0.1:4321/probe',
      'http://synthetic-user@127.0.0.1:4321/probe',
    ]) {
      await assert.rejects(
        exchange('POST', destination, {
          token: 'synthetic-token', body: { mode: 'synthetic' }, key: 'synthetic-key',
        }),
        /numeric loopback HTTP request/,
      );
    }
    assert.equal(fetches, 0);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('exchange preserves valid loopback path, query, headers and body', async (t) => {
  let received;
  const server = http.createServer(async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    received = { method: request.method, url: request.url, headers: request.headers,
      body: JSON.parse(Buffer.concat(chunks).toString()) };
    response.writeHead(200, { 'Content-Type': 'application/json' });
    response.end(JSON.stringify({ accepted: true }));
  });
  const origin = await listen(server);
  t.after(() => close(server));

  const response = await exchange('POST', `${origin}/v1/collections?mode=synthetic`, {
    token: 'synthetic-token', body: { amount: '25.00' }, key: 'synthetic-key',
  });

  assert.deepEqual(response, { status: 200, body: { accepted: true } });
  assert.equal(received.method, 'POST');
  assert.equal(received.url, '/v1/collections?mode=synthetic');
  assert.equal(received.headers.authorization, 'Bearer synthetic-token');
  assert.equal(received.headers['idempotency-key'], 'synthetic-key');
  assert.equal(received.headers['content-type'], 'application/json');
  assert.deepEqual(received.body, { amount: '25.00' });
});

test('exchange leaves redirects unfollowed', async (t) => {
  let followed = 0;
  const server = http.createServer((request, response) => {
    if (request.url === '/redirect') {
      response.writeHead(302, { Location: '/followed' });
      response.end();
      return;
    }
    followed += 1;
    response.writeHead(200, { 'Content-Type': 'application/json' });
    response.end('{}');
  });
  const origin = await listen(server);
  t.after(() => close(server));

  assert.deepEqual(await exchange('GET', `${origin}/redirect`, { expected: [302] }), { status: 302, body: null });
  assert.equal(followed, 0);
});

test('checkout waits for the full first pending observation on its own collection', { timeout: 5000 }, async (t) => {
  const path = '/v1/payments/fees/collections/first';
  const expected = { collectionId: 'first', billId: 'bill-one', billVersion: 1, state: 'pending' };
  let release;
  const blocked = new Promise((resolve) => { release = resolve; });
  let started;
  const reading = new Promise((resolve) => { started = resolve; });
  const server = http.createServer(async (request, response) => {
    response.writeHead(200, { 'Content-Type': 'application/json' });
    if (request.method === 'GET' && request.url === path) {
      response.flushHeaders();
      started();
      await blocked;
    }
    response.end(JSON.stringify(expected));
  });
  const proxy = await relay(await listen(server));
  t.after(async () => { release(); await proxy.close(); await close(server); });
  let ready = false;
  const observed = proxy.waitForCollectionRead(path, expected).then(() => { ready = true; });
  const read = exchange('GET', proxy.url + path);
  await reading;
  await exchange('POST', proxy.url + path);
  await exchange('GET', proxy.url + path + '-other');
  assert.equal(ready, false);
  release();
  await Promise.all([read, observed]);
  assert.equal(ready, true);
});

test('a failed, mismatched or missing initial observation stops checkout', async (t) => {
  const path = '/v1/payments/fees/collections/first';
  const expected = { collectionId: 'first', state: 'pending' };
  let status = 503;
  const server = http.createServer((request, response) => {
    response.writeHead(status, { 'Content-Type': 'application/json' });
    response.end(JSON.stringify({ ...expected, collectionId: 'other' }));
  });
  const proxy = await relay(await listen(server));
  t.after(async () => { await proxy.close(); await close(server); });
  for (const [code, reason] of [[503, /HTTP 503/], [200, /did not match/]]) {
    status = code;
    await Promise.all([
      assert.rejects(proxy.waitForCollectionRead(path, expected), reason),
      exchange('GET', proxy.url + path, { expected: [code] }),
    ]);
  }
  await assert.rejects(proxy.waitForCollectionRead(path, expected, 10), /timed out/);
});

test('a service that exits before readiness is refused with its own reason and no other log line', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'payment-native-'));
  t.after(() => rm(directory, { recursive: true }));
  const service = start(process.execPath, ['-e', `console.error('{"private":"value"}');
    console.error('adapter: payment listener could not bind'); process.exit(1);`], join(directory, 'service.log'));
  await service.exited;
  await assert.rejects(ready('http://127.0.0.1:9/', service),
    { message: 'native service exited before readiness (1): adapter: payment listener could not bind' });

  const silent = start(process.execPath, ['-e', `console.error('{"private":"value"}'); process.exit(2);`], join(directory, 'silent.log'));
  await silent.exited;
  await assert.rejects(ready('http://127.0.0.1:9/', silent),
    { message: 'native service exited before readiness (2): its log names no reason' });
});

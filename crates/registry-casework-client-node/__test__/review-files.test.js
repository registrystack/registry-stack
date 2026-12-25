'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { createHash } = require('node:crypto');
const { CaseworkClient } = require('../client');
const id = '00000000-0000-4000-8000-000000000001';
const report = Buffer.from([0x25, 0x50, 0x44, 0x46, 0x00, 0xff, 0x0a]);
const digest = bytes => `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
const file = { documentId: id, versionId: '00000000-0000-4000-8000-000000000002', digest: digest(report), mediaType: 'application/pdf', byteSize: report.length };

async function fixture(t) {
  const requests = [];
  const server = http.createServer((request, response) => {
    const chunks = [];
    request.on('data', chunk => chunks.push(chunk));
    request.on('end', () => {
      requests.push({ method: request.method, url: request.url, headers: request.headers, body: Buffer.concat(chunks) });
      const traceparent = '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01';
      if (request.method === 'DELETE') return response.writeHead(204, { traceparent }).end();
      const bytes = ['/file/content', '/context/file', '/result/file'].some(path => request.url.includes(path));
      response.writeHead(200, { 'content-type': bytes ? 'application/pdf' : 'application/json', traceparent });
      return response.end(bytes ? report : JSON.stringify({ file, status: 'ready' }));
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  return { requests, client: new CaseworkClient({ baseUrl: `http://127.0.0.1:${server.address().port}/tenant` }) };
}

test('a held task file is attached, read, opened and removed as bytes', async t => {
  const { client, requests } = await fixture(t);
  const attached = await client.attachReviewTaskFile('staff-token', 'staff', id, 'application/pdf', report);
  assert.deepEqual(attached.value, { file, status: 'ready' });
  assert.deepEqual(requests[0].body, report);
  assert.equal(requests[0].headers['registry-content-digest'], digest(report));
  assert.deepEqual((await client.reviewTaskFile('staff-token', 'staff', id)).value.file, file);
  const opened = await client.openReviewTaskFile('staff-token', 'staff', id, file);
  assert.ok(Buffer.isBuffer(opened.value));
  assert.deepEqual(opened.value, report);
  assert.deepEqual((await client.openReviewTaskContextFile('staff-token', 'staff', id, file)).value, report);
  assert.equal((await client.removeReviewTaskFile('staff-token', 'staff', id)).value, null);
  assert.deepEqual(requests.map(({ method }) => method), ['PUT', 'GET', 'GET', 'GET', 'DELETE']);
});

test('a producer opens only the version its result names', async t => {
  const { client } = await fixture(t);
  assert.deepEqual((await client.openReviewResultFile('producer-token', 'requester', id, file)).value, report);
  await assert.rejects(
    client.openReviewResultFile('producer-token', 'requester', id, { ...file, digest: digest(Buffer.from('other')) }),
    error => error.kind === 'protocol',
  );
});

// Run from a consumer with the default native package installed. See crates/CLIENTS.md.
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import client, { booking, notifications } from '@registrystack/client-node';

test('the installed default package omits Document Generation', async () => {
  const require = createRequire(import.meta.url);
  assert.equal(require('@registrystack/client-node').booking, booking);
  assert.equal(require('@registrystack/client-node').notifications, notifications);
  for (const name of ['documentGeneration', 'document-generation', 'document_generation']) {
    assert.ok(!(name in client));
  }
  await assert.rejects(import('@registrystack/client-node/document-generation'), {
    code: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
  });
});

test('installed clients read the booking project and submit a notification', async t => {
  const id = '0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d';
  const project = { projectId: 'clinic', policyRevision: 3, policyDigest: 'sha256:abc' };
  const receipt = { id, status: 'queued', links: { self: '/v1/messages/' + id, cancel: '/v1/messages/' + id + '/cancel' } };
  const seen = [];
  const server = createServer((request, response) => {
    seen.push([request.method, request.url, request.headers['idempotency-key']]);
    request.resume();
    const read = request.method === 'GET';
    response.writeHead(read ? 200 : 202, {
      'content-type': 'application/json',
      traceparent: '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01',
    });
    response.end(JSON.stringify(read ? project : receipt));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const baseUrl = 'http://127.0.0.1:' + server.address().port + '/';
  const appointments = new booking.BookingClient({ baseUrl });
  const notices = new notifications.NotificationsClient({ baseUrl });
  assert.deepEqual((await appointments.getBooking('fixture')).value, project);
  assert.deepEqual((await notices.submit('fixture', 'notice-1', {
    senderProfile: 'reminders-sms', to: { phone: '+15550100' }, content: { text: 'Appointment tomorrow' },
  })).value, receipt);
  assert.deepEqual(seen, [['GET', '/v1/booking', undefined], ['POST', '/v1/messages', 'notice-1']]);
});

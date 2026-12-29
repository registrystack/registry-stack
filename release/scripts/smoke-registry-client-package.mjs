#!/usr/bin/env node
// Offline construction smoke for the unified Node client package, imported the
// way an ESM application imports it. The CommonJS smoke beside this file covers
// `require()`. Both run against a packed tarball installed into a throwaway
// project, never against a checkout.

import assert from 'node:assert';
import * as client from '@registrystack/client-node';
import { breg, casework, discovery, evidence } from '@registrystack/client-node';

assert.strictEqual(typeof breg.BaseRegistryClient, 'function');
assert.strictEqual(typeof breg.verifyHookDelivery, 'function');
assert.strictEqual(typeof discovery.DiscoveryClient, 'function');
assert.strictEqual(typeof evidence.EvidenceClient, 'function');
assert.strictEqual(typeof casework.CaseworkClient, 'function');

// A published verification key from the Evidence client construction tests. An
// Evidence client refuses to exist without a usable trust anchor, so the smoke
// has to carry one to prove construction offline.
const trustedJwks = {
  keys: [
    {
      kty: 'EC',
      crv: 'P-256',
      kid: '_QkPweRjMZxmIHnz7v8tj3coTKx-90L2LRsZbkeP_Bo',
      alg: 'ES256',
      x: '3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4',
      y: 'GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU',
    },
  ],
};

assert.ok(new breg.BaseRegistryClient({
  baseUrl: 'https://registry.invalid',
  authorization: { static: 'placeholder-token' },
}));
assert.ok(new discovery.DiscoveryClient({
  baseUrl: 'https://discovery.invalid',
}));
assert.ok(new evidence.EvidenceClient({
  baseUrl: 'https://evidence.invalid',
  trustedJwks,
  revokedKeyIds: [],
  token: { static: 'placeholder-token' },
}));
assert.ok(new casework.CaseworkClient({ baseUrl: 'https://casework.invalid' }));

// Current client namespaces and the optional Document Generation subpath.
if (Object.hasOwn(client, 'notifications')) {
  assert.ok(new client.notifications.NotificationsClient({ baseUrl: 'https://notifications.invalid' }));
}
if (Object.hasOwn(client, 'booking')) {
  assert.ok(new client.booking.BookingClient({ baseUrl: 'https://booking.invalid' }));
}
if (Object.hasOwn(client, 'documentGeneration')) {
  const documents = await import('@registrystack/client-node/document-generation');
  assert.strictEqual(documents.DocumentGenerationClient, client.documentGeneration.DocumentGenerationClient);
  assert.ok(new documents.DocumentGenerationClient({ baseUrl: 'https://document-generation.invalid' }));
}

// Messaging joins published packages in v0.38.0. Older release smokes retain
// their original namespaces; source CI also exercises it before admission.
if (Object.hasOwn(client, 'messaging')) {
  assert.strictEqual(typeof client.messaging.MessagingClient, 'function');
  assert.ok(new client.messaging.MessagingClient({ baseUrl: 'https://messaging.invalid' }));
}

// Scheduling joins published packages in v0.40.0, under the same rule.
if (Object.hasOwn(client, 'scheduling')) {
  assert.strictEqual(typeof client.scheduling.SchedulingClient, 'function');
  assert.ok(new client.scheduling.SchedulingClient({ baseUrl: 'https://scheduling.invalid' }));
}

// Coordinator joins published unified clients in v0.44.0.
if (Object.hasOwn(client, 'coordinator')) {
  assert.strictEqual(typeof client.coordinator.CoordinatorClient, 'function');
  assert.ok(new client.coordinator.CoordinatorClient({ baseUrl: 'https://coordinator.invalid' }));
}

// Document Store is a Node-only local candidate until its release is selected.
if (Object.hasOwn(client, 'documents')) {
  const documents = await import('@registrystack/client-node/documents');
  assert.strictEqual(documents.DocumentsClient, client.documents.DocumentsClient);
  assert.ok(new documents.DocumentsClient({ baseUrl: 'https://documents.invalid' }));
}

// Held Render is exercised when explicitly assembled into a local candidate.
if (Object.hasOwn(client, 'render')) {
  assert.strictEqual(typeof client.render.RenderClient, 'function');
  assert.ok(new client.render.RenderClient({ baseUrl: 'https://render.invalid' }));
}

console.log('Unified Node Registry client package ESM smoke passed');

#!/usr/bin/env node
'use strict';

const assert = require('node:assert');
const client = require('@registrystack/client-node');
const { breg, casework, discovery, evidence } = client;

assert.strictEqual(typeof breg.BaseRegistryClient, 'function');
assert.strictEqual(typeof breg.verifyHookDelivery, 'function');
assert.strictEqual(typeof discovery.DiscoveryClient, 'function');
assert.strictEqual(typeof evidence.EvidenceClient, 'function');
assert.strictEqual(typeof casework.CaseworkClient, 'function');

assert.ok(new breg.BaseRegistryClient({
  baseUrl: 'https://registry.invalid',
  authorization: { static: 'placeholder-token' },
}));
assert.ok(new casework.CaseworkClient({ baseUrl: 'https://casework.invalid' }));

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
  const documents = require('@registrystack/client-node/documents');
  assert.strictEqual(documents.DocumentsClient, client.documents.DocumentsClient);
  assert.ok(new documents.DocumentsClient({ baseUrl: 'https://documents.invalid' }));
}

// Held Render is exercised when explicitly assembled into a local candidate.
if (Object.hasOwn(client, 'render')) {
  assert.strictEqual(typeof client.render.RenderClient, 'function');
  assert.ok(new client.render.RenderClient({ baseUrl: 'https://render.invalid' }));
}

console.log('Unified Node Registry client package smoke passed');

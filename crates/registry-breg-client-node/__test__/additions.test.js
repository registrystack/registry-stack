'use strict';
const assert = require('node:assert/strict');
const http = require('node:http');
const { createHash } = require('node:crypto');
const { test } = require('node:test');
const { BaseRegistryClient } = require('..');

test('additions preserve the submitted version and use exact binary exchanges', async () => {
  const id = '00000000-0000-4000-8000-000000000001';
  const file = '00000000-0000-4000-8000-000000000002';
  const revision = `sha256:${'a'.repeat(64)}`;
  const bytes = Buffer.from('support');
  const metadata = { id: 'additions', version: '1', revision, metadataVersion: '2', recordTypes: [], operations: [], actions: [],
    proposals: {actions: [{actionId: 'correct', accessProfile: 'writer', operations: ['get'], readableInputs: [], readableContextFields: []}],
      get: {method: 'GET', path: '/v1/proposals/{proposal_id}', accessProfiles: ['writer']}} };
  const document = {id, actionId: 'correct', actionRevision: revision, submissionVersion: 1, revision: 2, state: 'submitted', turn: 'official', effectDigest: revision, links: {},
    additions: {other: {id: 'other', maximumBytes: 64, maximumCount: 2, contentTypes: ['text/plain'], classification: 'restricted', items: [],
      links: {add: {method: 'POST', path: `/v1/proposals/${id}/additions/other`, accessProfile: 'writer', operation: 'add', ifMatch: '"condition"'}}}}};
  const formId = 'details';
  const formEntryId = '00000000-0000-4000-8000-000000000004';
  const formPath = `/v1/proposals/${id}/additional-forms/${formId}`;
  const messageId = '00000000-0000-4000-8000-000000000005';
  const threadPath = `/v1/proposals/${id}/messages`;
  const requests = [];
  const server = http.createServer(async (request, response) => {
    const chunks = []; for await (const chunk of request) chunks.push(chunk);
    requests.push({method: request.method, url: request.url, headers: request.headers, body: Buffer.concat(chunks)});
    response.setHeader('traceparent', '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01');
    response.setHeader('cache-control', 'no-store');
    if (request.url.includes(`/additions/${file}?`)) {
      response.setHeader('content-type', 'text/plain'); response.setHeader('content-disposition', 'attachment');
      response.setHeader('x-content-type-options', 'nosniff'); response.setHeader('vary', 'authorization');
      return response.end(bytes);
    }
    if (request.url.includes(threadPath)) {
      response.setHeader('content-type', 'application/json'); response.setHeader('vary', 'authorization, accept');
      if (request.method === 'GET') return response.end(JSON.stringify({items: document.messages.items, links: {}}));
      if (!request.url.includes(threadPath + '/read')) {
        const {text} = JSON.parse(requests.at(-1).body.toString());
        document.revision++;
        for (const link of Object.values(document.messages.links)) link.availability.observedRevision = document.revision;
        document.additions.other.links.add.availability.observedRevision = document.revision;
        document.additionalForms[formId].links.add.availability.observedRevision = document.revision;
        document.messages.count++;
        document.messages.items.unshift({id: messageId, from: 'party', partyRole: 'owner',
          mine: true, sentAt: '2026-11-27T00:00:00Z', text});
      }
      return response.end(JSON.stringify(document));
    }
    if (request.method === 'POST' && request.url.includes(formPath)) {
      document.revision++;
      document.formEntryId = formEntryId;
      document.additions.other.links.add.availability.observedRevision = document.revision;
      const slot = document.additionalForms[formId];
      slot.items.push({id: formEntryId, submissionVersion: 1, addedAt: '2026-11-27T00:00:00Z',
        input: JSON.parse(requests.at(-1).body.toString()).input});
      slot.links.add.availability.observedRevision = document.revision;
    } else if (request.method === 'POST') {
      document.revision++;
      document.additions.other.items.push({id: file, submissionVersion: 1, sha256: createHash('sha256').update(bytes).digest('hex'),
        byteSize: bytes.length, contentType: 'text/plain', addedAt: '2026-11-27T00:00:00Z', verificationStatus: 'notRequired',
        links: {download: {method: 'GET', path: `/v1/proposals/${id}/additions/${file}?submissionVersion=1`, accessProfile: 'writer', operation: 'download'}}});
    }
    response.setHeader('content-type', 'application/json'); response.setHeader('vary', 'authorization, accept');
    response.end(JSON.stringify(request.url.includes('/registry?') ? metadata : document));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const client = new BaseRegistryClient({baseUrl: `http://127.0.0.1:${server.address().port}/tenant/`});
    assert.equal(typeof client.addProposalAddition, 'function');
    assert.equal(typeof client.downloadProposalAddition, 'function');
    const contract = await client.registryContract('writer');
    const prior = await client.getProposal(contract.selectProposalGet('writer'), id);
    const before = requests.length;
    await assert.rejects(client.addProposalAddition(prior, 'other', 'application/pdf', bytes, 'refused'), error => error.kind === 'invalid-request');
    assert.equal(requests.length, before);
    const added = await client.addProposalAddition(prior, 'other', 'text/plain', bytes, 'addition-one');
    assert.equal(JSON.parse(added.documentJson).submissionVersion, 1);
    assert.deepEqual((await client.downloadProposalAddition(added, file)).body, bytes);
    const upload = requests[before];
    assert.equal(upload.method, 'POST'); assert.equal(upload.headers['if-match'], '"condition"');
    assert.equal(upload.headers['idempotency-key'], 'addition-one'); assert.deepEqual(upload.body, bytes);
    assert.equal(upload.url, `/tenant/v1/proposals/${id}/additions/other?accessProfile=writer`);
    const slot = document.additions.other;
    slot.maximumCount = 1;
    slot.items.push({...slot.items[0], id: '00000000-0000-4000-8000-000000000003', links: {}});
    slot.links.add.availability = {available: false, observedRevision: document.revision, reason: 'limit-reached', recovery: 'receipt-only'};
    const retained = await client.getProposal(contract.selectProposalGet('writer'), id);
    assert.equal(JSON.parse(retained.documentJson).additions.other.items.length, 2);
    assert.deepEqual((await client.downloadProposalAddition(retained, file)).body, bytes);
    document.additionalForms = {[formId]: {id: formId, maximumCount: 2, items: [],
      links: {add: {method: 'POST', path: formPath, accessProfile: 'writer', operation: 'add',
        ifMatch: '"form-condition"', availability: {available: true, observedRevision: document.revision}}}}};
    const withForm = await client.getProposal(contract.selectProposalGet('writer'), id);
    const sent = await client.addProposalFormEntry(withForm, formId, {confirmed: true}, 'form-one');
    assert.equal(JSON.parse(sent.documentJson).formEntryId, formEntryId);
    assert.deepEqual(JSON.parse(requests.at(-1).body.toString()), {input: {confirmed: true}});
    assert.equal(requests.at(-1).headers['idempotency-key'], 'form-one');
    assert.equal(requests.at(-1).headers['if-match'], '"form-condition"');
    const threadLink = (method, tail = '') => ({method, path: threadPath + tail, accessProfile: 'writer',
      operation: 'message', availability: {available: true, observedRevision: document.revision}});
    document.messages = {count: 0, unread: 0, items: [], links: {
      message: {...threadLink('POST'), ifMatch: '"message-condition"'},
      markRead: threadLink('POST', '/read'), list: threadLink('GET'),
    }};
    const current = await client.getProposal(contract.selectProposalGet('writer'), id);
    const delivered = await client.sendProposalMessage(current, '<b>literal</b>', 'send-one');
    assert.equal(JSON.parse(delivered.documentJson).messages.items[0].text, '<b>literal</b>');
    assert.equal(requests.at(-1).headers['idempotency-key'], 'send-one');
    const page = await client.listProposalMessages(delivered, '7', 2);
    assert.deepEqual(Object.fromEntries(new URL(requests.at(-1).url, 'http://localhost').searchParams),
      {accessProfile: 'writer', limit: '2', cursor: '7'});
    assert.equal(page.value.items[0].id, messageId);
    // A 32-bit conversion would read 2.5 as 2, and 2 ** 32 + 2 as 2.
    for (const limit of [-1, 2.5, 256, 2 ** 32 + 2, NaN]) {
      await assert.rejects(client.listProposalMessages(delivered, null, limit),
        error => error.kind === 'invalid-request' && /limit must be a whole number/.test(error.message));
    }
    await client.markProposalMessagesRead(delivered, messageId);
    assert.deepEqual(JSON.parse(requests.at(-1).body.toString()), {through: messageId});
    assert.equal(requests.at(-1).headers['if-match'], undefined);
    assert.equal(requests.at(-1).headers['idempotency-key'], undefined);
  } finally { await new Promise(resolve => server.close(resolve)); }
});

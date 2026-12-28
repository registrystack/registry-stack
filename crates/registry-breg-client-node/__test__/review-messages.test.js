'use strict';
const assert = require('node:assert/strict');
const http = require('node:http');
const { test } = require('node:test');
const { BaseRegistryClient } = require('..');

// A reviewer writes through the review context's thread link. BReg answers
// with the review context, with the Proposal document when the profile also
// holds Get, or with the thread alone while no review context is readable.
test('a review-context thread write accepts each answer BReg gives a reviewer', async () => {
  const id = '00000000-0000-4000-8000-000000000001';
  const question = '00000000-0000-4000-8000-000000000002';
  const reply = '00000000-0000-4000-8000-000000000003';
  const revision = `sha256:${'a'.repeat(64)}`;
  const threadPath = `/v1/proposals/${id}/messages`;
  const metadata = { id: 'review-messages', version: '1', revision, metadataVersion: '2',
    recordTypes: [], operations: [], actions: [], proposals: { actions: [
      { actionId: 'correct', accessProfile: 'reviewer', operations: ['get-review-context', 'message'],
        readableInputs: [], readableContextFields: [] },
    ] } };
  let observed = 2;
  const link = (method, tail = '') => ({ method, path: threadPath + tail, accessProfile: 'reviewer',
    operation: 'message', availability: { available: true, observedRevision: observed } });
  const thread = items => ({ count: items.length, unread: 0, items, links: {
    message: { ...link('POST'), ifMatch: `"condition-${observed}"` },
    markRead: link('POST', '/read'), list: link('GET') } });
  const party = { id: question, from: 'party', partyRole: 'owner', mine: false,
    sentAt: '2026-12-01T10:00:00Z', text: 'Is a scan enough?' };
  const mine = text => ({ id: reply, from: 'official', mine: true, sentAt: '2026-12-01T10:01:00Z', text });
  const context = items => ({ id, actionId: 'correct', actionRevision: revision, submissionVersion: 1,
    revision: observed, effectDigest: revision,
    subject: { source: 'review-messages', subjectType: 'proposal', id, version: '1', digest: revision },
    reviewable: true, context: { reference: 'opaque',
      contract: { id: 'urn:registry:breg:review-context:review-messages:correct:review', revision, schemaDigest: revision },
      fields: {}, messages: thread(items) } });
  const proposal = items => ({ id, actionId: 'correct', actionRevision: revision, submissionVersion: 1,
    revision: observed, state: 'submitted', effectDigest: revision, links: {}, messages: thread(items) });
  let answer = 'review';
  const requests = [];
  const server = http.createServer(async (request, response) => {
    const chunks = []; for await (const chunk of request) chunks.push(chunk);
    requests.push({ method: request.method, url: request.url, body: Buffer.concat(chunks) });
    response.setHeader('traceparent', '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01');
    response.setHeader('cache-control', 'no-store');
    response.setHeader('vary', 'authorization, accept');
    response.setHeader('content-type', 'application/json');
    if (request.url.includes('/registry?')) return response.end(JSON.stringify(metadata));
    if (request.method === 'GET' && request.url.includes(threadPath)) {
      return response.end(JSON.stringify({items: [party], links: {}}));
    }
    if (request.method === 'GET') return response.end(JSON.stringify(context([party])));
    observed += 1;
    const items = [mine(JSON.parse(requests.at(-1).body.toString()).text), party];
    const body = answer === 'review' ? context(items) : answer === 'proposal' ? proposal(items) : thread(items);
    return response.end(JSON.stringify(body));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const client = new BaseRegistryClient({ baseUrl: `http://127.0.0.1:${server.address().port}/tenant/` });
    const contract = await client.registryContract('reviewer');
    const binding = contract.selectProposalReviewContext('reviewer', 'correct');
    const first = (await client.readProposalReviewById(binding, id)).value;
    const page = await client.listProposalMessagesFromReview(binding, first, '7', 2);
    assert.equal(page.value.items[0].id, question);
    assert.deepEqual(Object.fromEntries(new URL(requests.at(-1).url, 'http://localhost').searchParams),
      {accessProfile: 'reviewer', limit: '2', cursor: '7'});
    for (const limit of [-1, 2.5, 256, 2 ** 32 + 2, NaN]) {
      await assert.rejects(client.listProposalMessagesFromReview(binding, first, null, limit),
        error => error.kind === 'invalid-request' && /limit must be a whole number/.test(error.message));
    }
    for (const [kind, member] of [['review', value => value.context.messages], ['proposal', value => value.messages],
      ['thread', value => value]]) {
      answer = kind;
      observed = 2;
      const read = (await client.readProposalReviewById(binding, id)).value;
      const sent = await client.sendProposalMessageFromReview(binding, read, `Reply as ${kind}`, `reply-${kind}`);
      const items = member(sent.value).items;
      assert.equal(items[0].text, `Reply as ${kind}`, kind);
      assert.equal(items[0].mine, true, kind);
      assert.equal(requests.at(-1).url, `/tenant${threadPath}?accessProfile=reviewer`);
      if (kind === 'thread') assert.equal(sent.value.context, undefined);
    }
  } finally { await new Promise(resolve => server.close(resolve)); }
});

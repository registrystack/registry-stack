'use strict';
const assert = require('node:assert/strict');
const http = require('node:http');
const { test } = require('node:test');
const { inspect } = require('node:util');
const { BaseRegistryClient, BaseRegistryClientError } = require('..');
const fixtures = require('../../registry-breg-client/tests/fixtures/proposal-response-tolerance.json');

test('Proposal Get decodes the shared raw response fixtures', async t => {
  let fixture;
  let promoted;
  const server = http.createServer((request, response) => {
    const metadata = request.url.includes('/v1/registry');
    response.statusCode = metadata ? 200 : fixture.status;
    if (response.statusCode !== 204) response.setHeader('content-type', response.statusCode < 300 ? 'application/json' : 'application/problem+json');
    response.setHeader('traceparent', '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01');
    response.setHeader('cache-control', 'no-store');
    response.setHeader('vary', 'authorization, accept');
    if (metadata) return response.end(JSON.stringify(fixtures.metadata));
    if (fixture.route === 'promoted' && !promoted) {
      promoted = true;
      return response.end(fixtures.heldProposal);
    }
    if (fixture.route === 'page' && !request.url.includes('/messages?')) {
      response.statusCode = 200;
      response.setHeader('content-type', 'application/json');
      return response.end(fixtures.heldProposal);
    }
    if (fixture.route === 'mark' && request.method === 'GET') {
      response.statusCode = 200;
      response.setHeader('content-type', 'application/json');
      return response.end(fixtures.heldProposal);
    }
    if (['promotedContext', 'promotedStatus'].includes(fixture.route)
      && request.url.split('?')[0].endsWith(fixtures.id)) return response.end(fixtures.heldProposal);
    if (['send', 'reviewMark'].includes(fixture.route) && request.method === 'GET') {
      response.statusCode = 200;
      response.setHeader('content-type', 'application/json');
      return response.end(fixtures.heldReview);
    }
    if (fixture.headerFault === 'media') response.setHeader('content-type', 'application/json');
    if (fixture.headerFault === 'framing') response.setHeader('content-length', '1');
    if (fixture.headerFault === 'cache') response.removeHeader('cache-control');
    if (fixture.headerFault === 'trace') response.setHeader('traceparent', 'invalid');
    response.end(fixture.body);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const client = new BaseRegistryClient({baseUrl: `http://127.0.0.1:${server.address().port}/`});
    const contract = await client.registryContract('reader');
    const get = contract.selectProposalGet('reader');
    const review = contract.selectProposalReviewContext('reader', 'correct');
    const exercise = async () => {
      if (fixture.route === 'list') {
        return JSON.parse((await client.listProposals(contract.selectProposals('reader'), {})).items[0].documentJson);
      }
      if (fixture.route === 'promoted') {
        const held = await client.getProposal(get, fixtures.id);
        return JSON.parse((await client.readProposal(held)).documentJson);
      }
      if (fixture.route === 'page') {
        const held = await client.getProposal(get, fixtures.id);
        return (await client.listProposalMessages(held, null, 2)).value;
      }
      if (fixture.route === 'batch') return (await client.readProposalReviewContextBatch(review, [fixtures.id])).value;
      if (fixture.route === 'mark') {
        return client.markProposalMessagesRead(await client.getProposal(get, fixtures.id), '00000000-0000-4000-8000-000000000002');
      }
      if (fixture.route === 'promotedContext' || fixture.route === 'promotedStatus') {
        const held = await client.getProposal(get, fixtures.id);
        return (fixture.route === 'promotedContext'
          ? await client.readProposalReviewContext(held) : await client.readProposalReviewStatus(held)).value;
      }
      if (fixture.route === 'status') {
        const status = contract.selectProposalReviewStatus('reader', 'correct');
        return (await client.readProposalReviewById(status, fixtures.id)).value;
      }
      if (fixture.route === 'context') return (await client.readProposalReviewById(review, fixtures.id)).value;
      if (fixture.route === 'reviewMark') {
        const held = (await client.readProposalReviewById(review, fixtures.id)).value;
        return client.markProposalMessagesReadFromReview(review, held, '00000000-0000-4000-8000-000000000002');
      }
      if (fixture.route === 'send') {
        const held = (await client.readProposalReviewById(review, fixtures.id)).value;
        return (await client.sendProposalMessageFromReview(review, held, 'Synthetic reply', 'response-fixture')).value;
      }
      return JSON.parse((await client.getProposal(get, fixtures.id)).documentJson);
    };
    for (fixture of fixtures.cases) await t.test(fixture.name, async () => {
      promoted = false;
      const result = exercise();
      if (fixture.name === 'additive') {
        const document = await result;
        assert.equal(document.futureMember, undefined);
        assert.equal(document.links['future-relation'], undefined);
        assert.equal(document.links.self.futureMember, undefined);
        const entry = document.additionalForms.extra.items[0];
        assert.equal(entry.input.futureMember, 'Declared input');
        assert.equal(entry.futureMember, undefined);
        assert.equal(document.messages.items[0].futureMember, undefined);
        return;
      }
      if (fixture.accept && fixture.status === 204) {
        const outcome = await result;
        if (fixture.route === 'mark') assert.equal(outcome, null);
        else {
          assert.equal(outcome.kind, 'complete');
          assert.equal(outcome.value, null);
          assert.equal(outcome.traceId, '4bf92f3577b34da6a3ce929d0e0e4736');
        }
        return;
      }
      if (fixture.accept && fixture.status === 200) {
        const document = await result;
        if (fixture.route !== 'mark' && fixture.name.endsWith('CurrentTurn')) {
          assert.equal(document.turn, 'official');
          assert.equal(document.futureMember, undefined);
        }
        if (fixture.name.endsWith('KeepsForms')) assert.deepEqual(document.context.additionalForms, {extra: 'extra'});
        if (fixture.name.startsWith('batchReader')) {
          const thread = document[0].context.messages;
          assert.equal(thread.unread, 1);
          const expected = {batchReaderOfficial: 'official', batchReaderParty: 'party'}[fixture.name];
          assert.equal(thread.readerSide, expected);
        }
        if (fixture.name === 'validCitedForm') {
          const entry = document.context.asks[0].answer.formEntries[0];
          assert.equal(entry.input.futureMember, 'Declared input');
          assert.equal(entry.futureMember, undefined);
        }
        if (fixture.name.endsWith('Forms8')) {
          const forms = (fixture.route === 'batch' ? document[0] : document).context.additionalForms;
          assert.equal(Object.keys(forms).length, 8);
          assert.equal(forms['form-8'], 'form-8');
        }
        if (fixture.route === 'reviewMark') {
          const member = {reviewMarkReviewReply: 'context', reviewMarkProposalReply: 'state', reviewMarkThreadReply: 'count'}[fixture.name];
          assert.ok(Object.hasOwn(document.value, member));
        }
        if (['threadUnavailablePair', 'pageThreadUnavailablePair'].includes(fixture.name)) {
          assert.deepEqual(document.links.message.availability, {
            available: false, observedRevision: 3, reason: 'limit-reached', recovery: 'receipt-only',
          });
        }
        if (fixture.name === 'reviewReplyWithBrokenOuterThread') {
          assert.ok(document.context.messages);
          assert.equal(document.count, undefined);
        }
        if (fixture.name === 'reviewSendIdOnlyPolicy') {
          assert.deepEqual(document.policy, {id: 'case-review'});
        }
        if (fixture.name === 'reviewSendPinnedPolicy') {
          assert.deepEqual(document.policy, JSON.parse(fixture.body).policy);
        }
        if (fixture.name === 'proposalReplyWithUnusedCounts') {
          assert.equal(document.state, 'submitted');
          assert.equal(document.count, undefined);
          assert.equal(document.unread, undefined);
        }
        if (fixture.name === 'proposalReplyWithUnusedContext') assert.equal(document.context, undefined);
        if (fixture.name === 'threadReplyWithUnusedAction') assert.equal(document.actionId, undefined);
        if (fixture.name === 'reviewReplyWithUnusedState') assert.equal(document.state, undefined);
        if (fixture.name === 'emptyPageLinks') assert.deepEqual(document.links, {});
        return;
      }
      await assert.rejects(result, error => {
        assert.ok(error instanceof BaseRegistryClientError);
        if (fixture.name.startsWith('threadProblem')) {
          const problem = JSON.parse(fixture.body);
          assert.equal(error.status, 400);
          assert.equal(error.traceId, problem.traceId);
          assert.equal(error.kind, fixture.accept ? 'problem' : 'protocol');
          assert.equal(error.code, fixture.accept ? problem.code : 'problem');
          assert.equal(error.fieldPath, fixture.accept ? problem.fieldPath : undefined);
        } else if (fixture.name.startsWith('unknown') || fixture.name.startsWith('futureSuffix')) {
          const {code, type} = JSON.parse(fixture.body);
          assert.equal(error.kind, 'problem');
          assert.equal(error.status, fixture.status);
          assert.equal(error.code, code);
          assert.equal(error.problemType, type);
          assert.equal(error.traceId, '4bf92f3577b34da6a3ce929d0e0e4736');
          assert.equal(error.outcomeUnknown, fixture.status >= 500);
          assert.ok(!inspect(error).includes(code));
          assert.doesNotMatch(inspect(error), /future\.refused|https:\/\/|Synthetic|Reworded/);
        } else if (fixture.name === 'legacyPlanRefusal') {
          assert.equal(error.kind, 'problem');
          assert.equal(error.status, 400);
          assert.equal(error.code, undefined);
          assert.equal(error.problemType, undefined);
          assert.equal(error.outcomeUnknown, false);
        } else if (fixture.name === 'rewordedKnown') {
          assert.equal(error.kind, 'not-found');
          assert.equal(error.status, 404);
          assert.equal(error.code, 'resource.not-found');
        } else if (fixture.status === 204) {
          assert.equal(error.kind, 'protocol');
          assert.equal(error.code, fixture.failure);
          assert.equal(error.status, 204);
          assert.equal(error.traceId, fixture.headerFault === 'trace' ? undefined : '4bf92f3577b34da6a3ce929d0e0e4736');
        } else if (fixture.status === 201) {
          assert.equal(error.kind, 'protocol');
          assert.equal(error.code, 'status');
          assert.equal(error.status, 201);
          assert.equal(error.traceId, '4bf92f3577b34da6a3ce929d0e0e4736');
        } else if (['context', 'batch', 'promotedContext', 'status', 'promotedStatus'].includes(fixture.route)) {
          assert.equal(error.kind, 'invalid-request');
          assert.equal(error.outcomeUnknown, false);
        } else if (fixture.status !== 200) {
          assert.equal(error.kind, 'protocol');
          assert.equal(error.code, 'problem');
        } else {
          assert.equal(error.kind, 'protocol');
          assert.equal(error.code, 'body');
          assert.equal(error.status, 200);
          assert.equal(error.traceId, '4bf92f3577b34da6a3ce929d0e0e4736');
          assert.equal(error.outcomeUnknown, true);
        }
        return true;
      });
    });
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});

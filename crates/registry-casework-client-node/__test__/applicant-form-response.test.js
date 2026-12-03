'use strict';

const assert = require('node:assert/strict');
const http = require('node:http');
const { test } = require('node:test');
const { CaseworkClient, CaseworkClientError } = require('../client');
const fixture = require('../../registry-casework-client/tests/fixtures/applicant-form-response.json');

const taskId = fixture.contextResponse.taskId;
const taskPath = `/v1/review-tasks/${taskId}`;
const traceparent = '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01';

test('Form responses survive the public ask and reviewer context operations', async (context) => {
  let wants = fixture.validWants;
  let formEntries;
  const observed = [];
  const server = http.createServer(async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    observed.push([request.method, request.url, Buffer.concat(chunks).toString()]);
    const template = request.method === 'POST' ? fixture.askResponse : structuredClone(fixture.contextResponse);
    if (request.method === 'GET' && formEntries !== undefined) {
      template.asks[0].answer.formEntries = formEntries;
    }
    response.writeHead(200, { 'content-type': 'application/json', traceparent });
    response.end(JSON.stringify(template).replace('"__WANTS__"', () => wants));
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  context.after(() => new Promise(resolve => server.close(resolve)));

  const client = new CaseworkClient({ baseUrl: `http://127.0.0.1:${server.address().port}/` });
  const ask = () => client.askApplicant('synthetic-token', 'staff', taskId, 2, 'ask-form', fixture.askRequest);
  const readContext = () => client.reviewTaskContext('synthetic-token', 'staff', taskId);
  const asked = (await ask()).value;
  const reviewerContext = (await readContext()).value;
  const [contextAsk] = reviewerContext.asks;
  assert.equal(asked.ask.askId, contextAsk.askId);
  assert.equal(asked.task.taskId, contextAsk.taskId);
  assert.deepEqual(asked.ask.wants, fixture.askRequest.wants);
  assert.deepEqual(contextAsk.wants, fixture.askRequest.wants);
  assert.deepEqual(reviewerContext.additionalForms, fixture.contextResponse.additionalForms);
  assert.deepEqual(reviewerContext.messages, fixture.contextResponse.messages);

  const expected = fixture.contextResponse.asks[0].answer;
  const { formEntries: [entry, changed], documents: [document] } = contextAsk.answer;
  assert.equal(entry.id, expected.formEntries[0].id);
  assert.deepEqual(entry.input, expected.formEntries[0].input);
  assert.equal(changed.id, expected.formEntries[1].id);
  assert.equal(changed.contractChanged, true);
  assert.equal(Object.hasOwn(changed, 'input'), false);
  assert.equal(document.sha256, expected.documents[0].sha256);
  const { futureDownloadMember, ...download } = expected.documents[0].download;
  assert.deepEqual(document.download, download);
  assert.deepEqual(observed[0].slice(0, 2), ['POST', `${taskPath}/asks?accessProfile=staff`]);
  assert.deepEqual(JSON.parse(observed[0][2]), fixture.askRequest);
  assert.deepEqual(observed[1].slice(0, 2), ['GET', `${taskPath}/context?accessProfile=staff`]);

  const expectBodyRefusal = operation => assert.rejects(operation(), error => {
    assert.ok(error instanceof CaseworkClientError);
    assert.equal(error.kind, 'protocol');
    assert.equal(error.protocolFailure, 'body');
    return true;
  });
  for (const [name, rawWants] of Object.entries(fixture.invalidWants)) {
    wants = rawWants;
    for (const operation of [ask, readContext]) {
      await context.test(`invalid want ${name} via ${operation.name}`, () => expectBodyRefusal(operation));
    }
  }
  for (const [name, rawWants] of Object.entries(fixture.mismatchedWants)) {
    wants = rawWants;
    await context.test(`mismatched wants ${name}`, () => expectBodyRefusal(ask));
  }
  wants = fixture.validWants;
  const entries = Array.from({ length: 33 }, (_, index) => ({
    ...expected.formEntries[0], id: `00000000-0000-0000-0000-${(100 + index).toString(16).padStart(12, '0')}`,
  }));
  formEntries = entries.slice(0, 32);
  assert.equal((await readContext()).value.asks[0].answer.formEntries.length, 32);
  for (const [name, invalid] of Object.entries({ ...fixture.invalidFormEntries, 'over-limit': entries })) {
    formEntries = invalid;
    await context.test(`invalid form entries ${name}`, () => expectBodyRefusal(readContext));
  }
});

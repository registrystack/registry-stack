'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const directResponses = require('../../registry-casework-client/tests/fixtures/direct-response-additions.json');

const POLICY_DIGEST =
  'sha256:38ea436942f78766fc2db332c18e3ed545ec4e907d3386ec41b0c2eeb60e7f6c';

test('facade exports the maintained client and mapped error', () => {
  const client = require('../client');
  assert.equal(typeof client.CaseworkClient, 'function');
  assert.equal(typeof client.CaseworkClientError, 'function');
});

test('description accepts a development peer and ignores additive response members', async (context) => {
  const fixture = structuredClone(directResponses.description);
  const inspection = {
    version: '1', digest: POLICY_DIGEST, outcome: 'found',
    from: { policy: 'fire_safety', procedure: 'permit', step: 'inspect', untimed: true,
      question: { venue: 'venue' }, result: { access: 'access' } },
  };
  fixture.reviewPolicies[0].requiredAnswers = { inspection };
  fixture.reviewPolicies[0].stages[0].excludeInitiator = true;
  const server = http.createServer((request, response) => {
    request.resume();
    request.on('end', () => {
      response.writeHead(200, {
        'registry-posture': 'development',
        'content-type': 'application/json',
        traceparent: '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01',
      });
      response.end(JSON.stringify(fixture));
    });
  });
  await listen(server);
  context.after(() => new Promise((resolve) => server.close(resolve)));

  const { CaseworkClient } = require('../client');
  const client = new CaseworkClient({ baseUrl: `http://127.0.0.1:${server.address().port}/` });
  const description = await client.description('one-call-secret', 'staff');
  assert.equal(description.value.projectId, 'fixture');
  assert.equal(description.value.futureMember, undefined);
  assert.deepEqual(description.value.reviewPolicies[0].requiredAnswers, { inspection });
  assert.deepEqual(description.value.reviewPolicies[0].stages[0].asks, {
    answerWithin: { hours: 1 },
    pauseClocks: true,
  });
});

test('accepted-result binding diagnostics are bounded and precede token or HTTP effects', async () => {
  const { CaseworkClient, CaseworkClientError } = require('../client');
  const client = new CaseworkClient({ baseUrl: 'https://casework.example.invalid/' });
  const valid = { requestId: '00000000-0000-4000-8000-000000000001',
    policy: { id: 'review', version: '1', digest: `sha256:${'a'.repeat(64)}` },
    subject: { source: 'registry', type: 'case', id: 'one', version: '1', digest: `sha256:${'b'.repeat(64)}` },
    submissionDigest: `sha256:${'c'.repeat(64)}` };
  for (const field of Object.keys(valid)) {
    await assert.rejects(client.reviewResult('bad token canary', 'requester', { ...valid, [field]: 'canary-private-binding' }), error => {
      assert.ok(error instanceof CaseworkClientError);
      assert.equal(error.kind, 'invalid-request');
      assert.deepEqual(error.validation, { path: `$.${field}`, reason: 'binding-invalid', allowed: [] });
      assert.doesNotMatch(error.message, /canary/);
      return true;
    });
  }
  await assert.rejects(client.reviewResult('bad token canary', 'requester', { ...valid, requestId: '00000000-0000-0000-0000-000000000000' }), error => {
    assert.deepEqual(error.validation, { path: '$.requestId', reason: 'binding-invalid', allowed: [] });
    assert.equal(error.kind, 'invalid-request');
    return true;
  });
});

test('review result feed preserves distinct identifiers and refuses nil correlation identifiers', async (context) => {
  const nil = '00000000-0000-0000-0000-000000000000';
  const entry = {
    eventId: '00000000-0000-0000-0000-000000000008',
    requestId: '00000000-0000-0000-0000-000000000007',
    resultId: '00000000-0000-0000-0000-000000000099',
    completedAt: '2026-09-19T00:00:00Z',
  };
  const pages = [
    { items: [entry], nextCursor: entry.eventId },
    ...['requestId', 'resultId'].map((field) => ({
      items: [{ ...entry, [field]: nil }], nextCursor: entry.eventId,
    })),
  ];
  const observations = [];
  const server = http.createServer((request, response) => {
    observations.push({ path: request.url, headers: request.headers });
    request.resume();
    request.on('end', () => {
      response.writeHead(200, {
        'content-type': 'application/json',
        traceparent: '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01',
      });
      response.end(JSON.stringify(pages.shift()));
    });
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  context.after(() => new Promise((resolve) => server.close(resolve)));
  const { CaseworkClient, CaseworkClientError } = require('../client');
  const client = new CaseworkClient({ baseUrl: `http://127.0.0.1:${server.address().port}/tenant/` });
  const query = { cursor: entry.eventId, limit: 1 };

  const page = await client.reviewResults('one-call-secret', 'requester', query);
  assert.deepEqual(page.value.items, [entry]);
  assert.equal(page.value.nextCursor, entry.eventId);
  for (const field of ['requestId', 'resultId']) {
    await assert.rejects(() => client.reviewResults('one-call-secret', 'requester', query), (error) => {
      assert.ok(error instanceof CaseworkClientError, field);
      assert.equal(error.kind, 'protocol', field);
      assert.equal(error.protocolFailure, 'body', field);
      assert.equal(error.status, 200, field);
      assert.equal(error.traceId, '0123456789abcdef0123456789abcdef', field);
      assert.doesNotMatch(error.message, /one-call-secret|00000000-/);
      return true;
    });
  }
  assert.equal(observations.length, 3);
  assert.equal(pages.length, 0);
  for (const observation of observations) {
    assert.equal(observation.path, `/tenant/v1/review-results?cursor=${entry.eventId}&limit=1&accessProfile=requester`);
    assert.equal(observation.headers['registry-review-profile'], undefined);
    assert.equal(observation.headers['registry-casework-profile'], undefined);
  }
});

test('a configuration value the sanitizer refuses is a configuration error', () => {
  const { CaseworkClient, CaseworkClientError } = require('../client');
  const baseUrl = 'https://casework.example/';
  for (const [label, config] of [
    ['an unsafe integer', { baseUrl, attemptTimeoutMilliseconds: Number.MAX_SAFE_INTEGER + 1 }],
    ['an overflowing response bound', { baseUrl, maximumResponseBytes: 4294967297 }],
    ['a negative attempt timeout', { baseUrl, attemptTimeoutMilliseconds: -1 }],
    ['a fractional connect timeout', { baseUrl, connectTimeoutMilliseconds: 1.5 }],
    ['a non-finite number', { baseUrl, maximumResponseBytes: Infinity }],
    ['an unknown member', { baseUrl, maximumResponseByte: 1500 }],
    ['the retired response-bound spelling', { baseUrl, maxResponseBytes: 1500 }],
    ['the retired timeout spelling', { baseUrl, requestTimeoutMilliseconds: 1500 }],
    ['the retired retry spelling', { baseUrl, maxMutationRetries: 0 }],
    ['an undefined member', { baseUrl, userAgent: undefined }],
    ['a null member', { baseUrl, userAgent: null }],
    ['a binary trust bundle', { baseUrl, trustedRootCertificates: Buffer.from('not PEM text') }],
    ['a function', { baseUrl, userAgent: () => 'casework-test' }],
    ['a date', { baseUrl, attemptTimeoutMilliseconds: new Date(0) }],
    ['a proxy', new Proxy({ baseUrl }, {})],
    ['no configuration', undefined],
  ]) {
    assert.throws(() => new CaseworkClient(config), (error) => {
      assert.ok(error instanceof CaseworkClientError, label);
      assert.equal(error.kind, 'configuration', label);
      assert.equal(error.outcomeUnknown, false, label);
      return true;
    });
  }
});

test('review task discovery validates selectors before I/O', async () => {
  const { CaseworkClient, CaseworkClientError } = require('../client');
  const client = new CaseworkClient({ baseUrl: 'https://casework.example.test/' });
  assert.equal(typeof client.supervisoryReviewTasks, 'function');
  assert.equal(typeof client.ownReviewDecisions, 'function');
  for (const call of [
    () => client.reviewTasks('one-call-secret', 'staff', { ownership: 'someone-elses' }),
    () => client.reviewTasks('one-call-secret', 'staff', { ownership: 'assigned_to_me' }),
    () => client.supervisoryReviewTasks('one-call-secret', 'supervisor', { ownership: 'unclaimed' }),
    () => client.supervisoryReviewTasks('one-call-secret', 'supervisor', { state: 'unclaimed' }),
    ...[{ author: 'colleague' }, { ownership: 'assigned-to-me' }, { cursor: 'not-a-uuid' }, { limit: 0 }, { limit: 101 }].map((query) => () =>
      client.ownReviewDecisions('one-call-secret', 'staff', query)),
    ...['', 'not-a-uuid', 42, {}, []].map((requestId) => () =>
      client.supervisoryReviewTasks('one-call-secret', 'supervisor', { requestId })),
  ]) {
    await assert.rejects(call, (error) => {
      assert.ok(error instanceof CaseworkClientError);
      assert.equal(error.kind, 'invalid-request');
      return true;
    });
  }
});

test('review task context uses the exact route and forwards the optional source profile', async (context) => {
  let observed;
  const server = http.createServer((request, response) => {
    observed = { path: request.url, headers: request.headers };
    request.resume();
    request.on('end', () => {
      response.writeHead(200, {
        'content-type': 'application/json',
        traceparent: '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01',
      });
      response.end(fixtureStringify({
        taskId: '00000000-0000-0000-0000-000000000000',
        requestId: '10000000-0000-4000-8000-000000000001',
        subject: {
          source: 'professional-licences', type: 'change-request', id: 'correction-42', version: '1',
          digest: `sha256:${'a'.repeat(64)}`,
        },
        asks: directResponses.asks,
        requesterReference: 'correction-42',
        title: 'Review licence correction',
        policy: { id: 'registry-correction', version: '1', digest: POLICY_DIGEST },
        policyClosure: {
          identity: { id: 'registry-correction', version: '1', digest: POLICY_DIGEST },
          purpose: 'approval', contextStrategy: 'source',
          stages: [{ id: 'review', queue: 'review', decidingProfiles: ['staff'], requiredApprovals: 1, excludeInitiator: false, excludePreviousStageReviewers: false }],
          retention: { terminalRetentionDays: 30, accountabilityRetentionDays: 30 },
          displaySchema: { type: 'object', additionalProperties: false, properties: {} },
          outcomes: [{ id: 'approved', label: 'Approve', settlement: 'approved', reasonRequired: false, publicReason: 'optional' }],
        },
        context: {
          strategy: 'source', reference: 'correction-42', bindingStatus: 'current',
          projection: {
            binding: {
              sourceRevision: 'revision-42', version: '1', generation: 'generation-42',
              integrity: `sha256:${'a'.repeat(64)}`,
            },
            displayReference: 'Correction 42', display: {},
          },
        },
      }));
    });
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  context.after(() => new Promise((resolve) => server.close(resolve)));

  const { port } = server.address();
  const { CaseworkClient } = require('../client');
  const client = new CaseworkClient({ baseUrl: `http://127.0.0.1:${port}/` });
  const result = await client.reviewTaskContext(
    'one-call-secret',
    'staff',
    '00000000-0000-0000-0000-000000000000',
    'reviewer',
  );

  assert.equal(result.value.title, 'Review licence correction');
  const [ask] = result.value.asks;
  assert.deepEqual(ask.wants, [{ kind: 'answer' }, { kind: 'document' }]);
  assert.equal(ask.answer.text, 'Synthetic answer');
  assert.equal(ask.answer.futureAnswerMember, undefined);
  const [document] = ask.answer.documents;
  assert.equal(document.id, 'document-1');
  assert.equal(document.byteSize, 42);
  assert.equal(document.futureDocumentMember, undefined);
  assert.deepEqual(document.download, {
    method: 'GET', operation: 'read-document', accessProfile: 'reviewer', path: '/documents/document-1',
  });
  assert.equal(result.value.context.projection.displayReference, 'Correction 42');
  assert.equal(observed.path, '/v1/review-tasks/00000000-0000-0000-0000-000000000000/context?accessProfile=staff');
  assert.equal(observed.headers.authorization, 'Bearer one-call-secret');
  assert.equal(observed.headers['registry-casework-profile'], undefined);
  assert.equal(observed.headers['registry-review-profile'], undefined);
  assert.equal(observed.headers['registry-source-profile'], 'reviewer');
});

test('supervisory review task discovery preserves the bounded row and query', async (context) => {
  let observed;
  const nextCursor = '00000000-0000-0000-0000-000000000008';
  const server = http.createServer((request, response) => {
    observed = { path: request.url, headers: request.headers };
    request.resume();
    request.on('end', () => {
      response.writeHead(200, {
        'content-type': 'application/json',
        traceparent: '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01',
      });
      const params = new URL(request.url, 'http://fixture').searchParams;
      if (params.get('state') === 'decided' && !params.has('cursor')) {
        response.end(fixtureStringify({ items: [], status: 'budget-exhausted', nextCursor }));
        return;
      }
      response.end(fixtureStringify({
        items: [{
          taskId: '00000000-0000-0000-0000-000000000007',
          requestId: '00000000-0000-0000-0000-000000000009',
          queue: 'reviews',
          revision: 3,
          state: 'decided',
          accountabilityEventId: '00000000-0000-0000-0000-000000000011',
        }],
        status: 'complete',
      }));
    });
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  context.after(() => new Promise((resolve) => server.close(resolve)));

  const { port } = server.address();
  const { CaseworkClient } = require('../client');
  const client = new CaseworkClient({ baseUrl: `http://127.0.0.1:${port}/` });
  const result = await client.supervisoryReviewTasks(
    'one-call-secret',
    'supervisor',
    {
      queue: 'reviews',
      requestId: '00000000-0000-0000-0000-000000000009',
      cursor: '00000000-0000-0000-0000-000000000008',
      limit: 10,
    },
    'reviewer',
  );

  assert.equal(result.value.items[0].accountabilityEventId, '00000000-0000-0000-0000-000000000011');
  assert.equal(observed.path, '/v1/review-tasks/supervision?queue=reviews&requestId=00000000-0000-0000-0000-000000000009&cursor=00000000-0000-0000-0000-000000000008&limit=10&accessProfile=supervisor');
  assert.equal(observed.headers['registry-casework-profile'], undefined);
  assert.equal(observed.headers['registry-review-profile'], undefined);
  assert.equal(observed.headers['registry-source-profile'], 'reviewer');
  const query = { queue: 'reviews', requestId: '00000000-0000-0000-0000-000000000009', state: 'decided', limit: 10 };
  const first = await client.supervisoryReviewTasks('one-call-secret', 'supervisor', query, 'reviewer');
  assert.deepEqual(first.value, { items: [], status: 'budget-exhausted', nextCursor });
  const continued = await client.supervisoryReviewTasks(
    'one-call-secret', 'supervisor', { ...query, cursor: first.value.nextCursor }, 'reviewer',
  );
  assert.deepEqual(continued.value, result.value);
  const url = new URL(observed.path, 'http://fixture');
  assert.equal(url.pathname, '/v1/review-tasks/supervision');
  assert.deepEqual([...url.searchParams].sort(), [
    ['accessProfile', 'supervisor'], ['cursor', nextCursor], ['limit', '10'],
    ['queue', 'reviews'], ['requestId', query.requestId], ['state', 'decided'],
  ]);
  assert.equal(observed.headers['registry-source-profile'], 'reviewer');
  await assert.rejects(client.supervisoryReviewTasks(
    'one-call-secret', 'supervisor',
    { requestId: '00000000-0000-0000-0000-000000000010' },
    'reviewer',
  ), (error) => error.kind === 'protocol' && error.protocolFailure === 'body');
});

test('own decisions preserve the reference and pinned receipt through the native client', async (context) => {
  let observed;
  const server = http.createServer((request, response) => {
    observed = { path: request.url, headers: request.headers };
    request.resume();
    request.on('end', () => {
      response.writeHead(200, {
        'content-type': 'application/json',
        traceparent: '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01',
      });
      response.end(fixtureStringify({
        items: [{
          taskId: '00000000-0000-0000-0000-000000000007',
          requestId: '00000000-0000-0000-0000-000000000009',
          queue: 'reviews', requesterReference: 'BATCH-0042', title: 'Review batch',
          decisionReceipt: {
            policy: { id: 'registry-correction', version: '1', digest: POLICY_DIGEST },
            decision: 'answer', outcome: 'confirm', outcomeLabel: 'Confirm',
            decidedAt: '2026-10-10T01:00:00Z',
          },
        }], status: 'complete',
      }));
    });
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  context.after(() => new Promise((resolve) => server.close(resolve)));
  const { CaseworkClient } = require('../client');
  const client = new CaseworkClient({ baseUrl: `http://127.0.0.1:${server.address().port}/` });
  const page = await client.ownReviewDecisions('staff-token', 'staff', { queue: 'reviews', limit: 10 }, 'reviewer');
  assert.deepEqual(Object.keys(page.value.items[0]).sort(), ['decisionReceipt', 'queue', 'requestId', 'requesterReference', 'taskId', 'title']);
  assert.equal(page.value.items[0].requesterReference, 'BATCH-0042');
  assert.equal(page.value.items[0].decisionReceipt.outcome, 'confirm');
  assert.equal(page.value.items[0].decisionReceipt.outcomeLabel, 'Confirm');
  assert.equal(observed.path, '/v1/review-tasks/own-decisions?queue=reviews&limit=10&accessProfile=staff');
  assert.equal(observed.headers['registry-casework-profile'], undefined);
  assert.equal(observed.headers['registry-review-profile'], undefined);
  assert.equal(observed.headers['registry-source-profile'], 'reviewer');
  await assert.rejects(client.ownReviewDecisions('staff-token', 'staff', { queue: 'another' }),
    (error) => error.kind === 'protocol' && error.protocolFailure === 'body');
});

test('review note forwards the optional source profile and idempotency key', async (context) => {
  let observed;
  const server = http.createServer((request, response) => {
    observed = { path: request.url, headers: request.headers };
    request.resume();
    request.on('end', () => {
      response.writeHead(200, {
        'content-type': 'application/json',
        traceparent: '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01',
      });
      response.end(fixtureStringify({
        eventId: '10000000-0000-4000-8000-000000000001',
        requestId: '00000000-0000-0000-0000-000000000000',
        kind: 'note',
        detail: { audience: 'reviewers', note: 'Review note' },
        occurredAt: '2026-09-20T00:00:00Z',
      }));
    });
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  context.after(() => new Promise((resolve) => server.close(resolve)));

  const { port } = server.address();
  const { CaseworkClient } = require('../client');
  const client = new CaseworkClient({ baseUrl: `http://127.0.0.1:${port}/` });
  const result = await client.addReviewNote(
    'one-call-secret',
    'staff',
    '00000000-0000-0000-0000-000000000000',
    'note-1',
    { audience: 'reviewers', note: 'Review note' },
    'reviewer',
  );

  assert.equal(result.value.kind, 'note');
  assert.equal(observed.path, '/v1/review-requests/00000000-0000-0000-0000-000000000000/notes?accessProfile=staff');
  assert.equal(observed.headers.authorization, 'Bearer one-call-secret');
  assert.equal(observed.headers['registry-casework-profile'], undefined);
  assert.equal(observed.headers['registry-review-profile'], undefined);
  assert.equal(observed.headers['registry-source-profile'], 'reviewer');
  assert.equal(observed.headers['idempotency-key'], 'note-1');
});

test('review clocks forward the optional source profile', async (context) => {
  let observed;
  const server = http.createServer((request, response) => {
    observed = { path: request.url, headers: request.headers };
    request.resume();
    request.on('end', () => {
      response.writeHead(200, {
        'content-type': 'application/json',
        traceparent: '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01',
      });
      response.end('[]');
    });
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  context.after(() => new Promise((resolve) => server.close(resolve)));

  const { port } = server.address();
  const { CaseworkClient } = require('../client');
  const client = new CaseworkClient({ baseUrl: `http://127.0.0.1:${port}/` });
  const result = await client.reviewClocks(
    'one-call-secret',
    'staff',
    '00000000-0000-0000-0000-000000000000',
    'reviewer',
  );

  assert.deepEqual(result.value, []);
  assert.equal(observed.path, '/v1/review-requests/00000000-0000-0000-0000-000000000000/clocks?accessProfile=staff');
  assert.equal(observed.headers.authorization, 'Bearer one-call-secret');
  assert.equal(observed.headers['registry-casework-profile'], undefined);
  assert.equal(observed.headers['registry-review-profile'], undefined);
  assert.equal(observed.headers['registry-source-profile'], 'reviewer');
});

test('decision forwards the selected source profile with mutation headers', async (context) => {
  let observed;
  const server = http.createServer((request, response) => {
    observed = { path: request.url, headers: request.headers };
    request.resume();
    request.on('end', () => {
      response.writeHead(200, {
        'content-type': 'application/json',
        traceparent: '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01',
      });
      response.end('{}');
    });
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  context.after(() => new Promise((resolve) => server.close(resolve)));

  const { port } = server.address();
  const { CaseworkClient } = require('../client');
  const client = new CaseworkClient({ baseUrl: `http://127.0.0.1:${port}/` });
  await assert.rejects(client.decideReviewTask(
    'one-call-secret', 'staff', '00000000-0000-0000-0000-000000000009',
    9, 'attempt-9', { decision: { type: 'approve', outcome: 'approved' } }, 'reviewer',
  ), (error) => error.kind === 'protocol');

  assert.equal(observed.path, '/v1/review-tasks/00000000-0000-0000-0000-000000000009/decisions?accessProfile=staff');
  assert.equal(observed.headers.authorization, 'Bearer one-call-secret');
  assert.equal(observed.headers['registry-casework-profile'], undefined);
  assert.equal(observed.headers['registry-review-profile'], undefined);
  assert.equal(observed.headers['registry-source-profile'], 'reviewer');
  assert.equal(observed.headers['if-match'], '"9"');
  assert.equal(observed.headers['idempotency-key'], 'attempt-9');
});

test('an undeclared outcome refusal names the outcomes the review policy declares', async (context) => {
  const server = http.createServer((request, response) => {
    request.resume();
    request.on('end', () => {
      response.writeHead(400, {
        'content-type': 'application/problem+json',
        traceparent: '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01',
        'registry-casework-validation-path': '$.outcome',
        'registry-casework-validation-reason': 'outcome-not-declared',
        'registry-casework-validation-allowed': 'approved,approved-with-note',
      });
      response.end(JSON.stringify({
        type: 'https://id.registrystack.org/problems/registry-casework/request/invalid',
        title: 'Invalid request',
        status: 400,
        detail: 'The Casework request is invalid.',
        code: 'request.invalid',
        traceId: '0123456789abcdef0123456789abcdef',
      }));
    });
  });
  await listen(server);
  context.after(() => new Promise((resolve) => server.close(resolve)));

  const { port } = server.address();
  const { CaseworkClient } = require('../client');
  const client = new CaseworkClient({ baseUrl: `http://127.0.0.1:${port}/` });
  await assert.rejects(client.decideReviewTask(
    'one-call-secret', 'staff', '00000000-0000-0000-0000-000000000009',
    9, 'attempt-9', { decision: { type: 'approve', outcome: 'accepted' } },
  ), (error) => {
    assert.equal(error.code, 'request.invalid');
    assert.deepEqual(error.validation, {
      path: '$.outcome',
      reason: 'outcome-not-declared',
      allowed: ['approved', 'approved-with-note'],
    });
    return true;
  });
});

test('a request with a member the service does not know names that member', async (context) => {
  const server = http.createServer((request, response) => {
    request.resume();
    request.on('end', () => {
      const prefix = request.url.startsWith('/v1/review-requests') ? 'registry-review' : 'registry-casework';
      response.writeHead(422, {
        'content-type': 'application/problem+json',
        traceparent: '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01',
        [`${prefix}-validation-path`]: '$.work',
        [`${prefix}-validation-reason`]: 'schema-mismatch',
      });
      response.end(JSON.stringify({
        type: 'https://id.registrystack.org/problems/registry-casework/request/unprocessable',
        title: 'Request could not be processed',
        status: 422,
        detail: 'The request body does not match the Casework contract.',
        code: 'request.unprocessable',
        traceId: '0123456789abcdef0123456789abcdef',
      }));
    });
  });
  await listen(server);
  context.after(() => new Promise((resolve) => server.close(resolve)));

  const { port } = server.address();
  const { CaseworkClient, submissionDigest } = require('../client');
  const client = new CaseworkClient({ baseUrl: `http://127.0.0.1:${port}/` });
  const digest = `sha256:${'a'.repeat(64)}`;
  const request = {
    policy: { id: 'office-question' },
    subject: { source: 'events', type: 'event', id: 'event-7', version: '1', digest },
    requesterReference: 'event-7',
    work: { procedure: 'small-event-permit', step: 'check-place' },
    context: { mode: 'submitted', snapshot: {} },
  };
  for (const call of [
    () => client.createOrRecoverReviewRequest(
      'one-call-secret', 'producer', 'ask-1', request, submissionDigest('coordinator', 'events', request),
    ),
    () => client.decideReviewTask(
      'one-call-secret', 'staff', '00000000-0000-0000-0000-000000000009',
      9, 'attempt-9', { decision: { type: 'approve', outcome: 'approved' } },
    ),
  ]) {
    await assert.rejects(call(), (error) => {
      assert.equal(error.code, 'request.unprocessable');
      assert.deepEqual(error.validation, { path: '$.work', reason: 'schema-mismatch', allowed: [] });
      return true;
    });
  }
});

test('directory target discovery preserves its exact purpose context without source authority', async (context) => {
  let observed;
  const server = http.createServer((request, response) => {
    observed = { url: request.url, headers: request.headers };
    request.resume();
    request.on('end', () => {
      response.writeHead(200, {
        'content-type': 'application/json',
        traceparent: '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01',
      });
      response.end(fixtureStringify({
        items: [{ issuer: 'https://id.example', subject: 'cover-officer', displayName: 'Cover Officer' }],
        nextCursor: 'target-next',
        status: 'complete',
      }));
    });
  });
  await listen(server);
  context.after(() => new Promise((resolve) => server.close(resolve)));

  const { CaseworkClient } = require('../client');
  const client = new CaseworkClient({ baseUrl: `http://127.0.0.1:${server.address().port}/` });
  const page = await client.directoryTargets('one-call-secret', 'supervisor', {
    purpose: 'absence-cover',
    personIssuer: 'https://id.example',
    personSubject: 'absent-officer',
    cursor: 'opaque-target-cursor',
    limit: 25,
  });

  const query = new URL(observed.url, 'http://fixture.invalid').searchParams;
  assert.equal(query.get('purpose'), 'absence-cover');
  assert.equal(query.get('personIssuer'), 'https://id.example');
  assert.equal(query.get('personSubject'), 'absent-officer');
  assert.equal(query.get('cursor'), 'opaque-target-cursor');
  assert.equal(query.get('limit'), '25');
  assert.equal(query.get('accessProfile'), 'supervisor');
  assert.equal(observed.headers['registry-casework-profile'], undefined);
  assert.equal(observed.headers['registry-review-profile'], undefined);
  assert.equal(observed.headers['registry-source-profile'], undefined);
  assert.deepEqual(page.value, {
    items: [{ issuer: 'https://id.example', subject: 'cover-officer', displayName: 'Cover Officer' }],
    nextCursor: 'target-next',
    status: 'complete',
  });
});

test('absence list carries caller pagination and the next cursor', async (context) => {
  let observed;
  const server = http.createServer((request, response) => {
    request.resume();
    request.on('end', () => {
      observed = { path: request.url, headers: request.headers };
      response.writeHead(200, {
        'content-type': 'application/json',
        traceparent: '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01',
      });
      response.end(fixtureStringify({ directoryRevision: 12, items: [], nextCursor: 'absence-next' }));
    });
  });
  await listen(server);
  context.after(() => new Promise((resolve) => server.close(resolve)));

  const { CaseworkClient } = require('../client');
  const client = new CaseworkClient({ baseUrl: `http://127.0.0.1:${server.address().port}/` });
  const absences = await client.absences(
    'one-call-secret',
    'staff',
    { cursor: 'opaque-absence-cursor', limit: 1000 },
  );

  assert.equal(absences.value.directoryRevision, 12);
  assert.deepEqual(absences.value.items, []);
  assert.equal(absences.value.nextCursor, 'absence-next');
  assert.equal(observed.path, '/v1/directory/absences?cursor=opaque-absence-cursor&limit=1000&accessProfile=staff');
  assert.equal(observed.headers.authorization, 'Bearer one-call-secret');
  assert.equal(observed.headers['registry-casework-profile'], undefined);
  assert.equal(observed.headers['registry-review-profile'], undefined);
  assert.equal(observed.headers['registry-source-profile'], undefined);

  await client.absences('one-call-secret');
  assert.equal(observed.path, '/v1/directory/absences');
  assert.equal(observed.headers['registry-casework-profile'], undefined);
  assert.equal(observed.headers['registry-review-profile'], undefined);
});

test('ask responses require their contract shapes', async context => {
  const fixtures = require('../../registry-casework-client/tests/fixtures/ask-response-shapes.json');
  const { inspect } = require('node:util');
  const { CaseworkClient } = require('../client');
  for (const fixture of fixtures) {
    await context.test(fixture.name, async subtest => {
      let requests = 0;
      const server = http.createServer((request, response) => {
        requests += 1;
        request.resume();
        request.on('end', () => {
          response.writeHead(fixture.status, {
            'content-type': fixture.status === 200 ? 'application/json' : 'application/problem+json',
            traceparent: '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01',
            ...fixture.headers,
          });
          response.end(fixture.body);
        });
      });
      await listen(server);
      subtest.after(() => new Promise(resolve => server.close(resolve)));
      const client = new CaseworkClient({ baseUrl: `http://127.0.0.1:${server.address().port}/` });
      const task = '00000000-0000-0000-0000-000000000001';
      const call = () => ({
        context: () => client.reviewTaskContext('fixture-token', 'staff', task),
        ask: () => client.askApplicant('fixture-token', 'staff', task, 2, 'ask-1', {
          text: 'Send the signed form.', wants: [{ kind: 'answer' }],
        }),
        policy: () => client.reviewPolicy('fixture-token', 'staff', 'review'),
        policies: () => client.reviewPolicies('fixture-token', 'staff'),
        description: () => client.description('fixture-token', 'staff'),
      })[fixture.route]();
      if (fixture.accepted) {
        await call();
      } else {
        await assert.rejects(call, error => {
          assert.equal(error.status, fixture.status);
          if (fixture.status === 400) {
            assert.equal(error.kind, 'problem');
            assert.equal(error.validation.path, '$.remote-path-canary');
            assert.deepEqual(error.validation.allowed, ['remote-value-canary']);
            assert.doesNotMatch(inspect(error), /remote-(path|value)-canary/);
          } else {
            assert.equal(error.kind, 'protocol');
            assert.equal(error.protocolFailure, 'body');
            if (fixture.route === 'ask') assert.equal(error.outcomeUnknown, true);
          }
          return true;
        });
      }
      assert.equal(requests, 1);
    });
  }
});

test('direct and Review-backed problems share the raw HTTP contract', async (context) => {
  const fixtures = require('../../registry-casework-client/tests/fixtures/problem-responses.json');
  const { inspect } = require('node:util');
  const { CaseworkClient } = require('../client');
  for (const fixture of fixtures) {
    await context.test(fixture.name, async (subtest) => {
      const server = http.createServer((request, response) => {
        response.writeHead(fixture.status, {
          'content-type': 'application/problem+json',
          traceparent: '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01',
          ...fixture.headers,
        });
        response.end(fixture.body);
      });
      await listen(server);
      subtest.after(() => new Promise((resolve) => server.close(resolve)));
      const client = new CaseworkClient({ baseUrl: `http://127.0.0.1:${server.address().port}/` });
      for (const [route, call] of [
        ['direct', () => client.description('fixture-token', 'requester')],
        ['delegated', () => client.reviewResults('fixture-token', 'requester', {})],
      ]) {
        await assert.rejects(call, (error) => {
          assert.equal(error.kind, fixture[route] ? 'problem' : 'protocol');
          assert.equal(error.status, fixture.status);
          const diagnostic = `${error} ${inspect(error)} ${JSON.stringify(error)}`;
          assert.doesNotMatch(diagnostic, /Synthetic future/);
          if (fixture[route]) {
            const body = JSON.parse(fixture.body);
            assert.equal(error.code, body.code);
            assert.equal(error.problemType, body.type);
            assert.equal(error.traceId, body.traceId);
            assert.equal(error.outcomeUnknown, fixture.status >= 500);
            assert.equal(error.validation, undefined);
            if (body.code !== 'request.invalid') {
              assert.equal(error.detail, undefined);
              assert.ok(!diagnostic.includes(body.code));
              assert.ok(!diagnostic.includes(body.type));
            }
          }
          return true;
        });
      }
    });
  }
});

test('unknown future problem code stays a problem without recovery metadata', async (context) => {
  const server = problemServer(directResponses.problem);
  await listen(server);
  context.after(() => new Promise((resolve) => server.close(resolve)));

  const { port } = server.address();
  const { CaseworkClient } = require('../client');
  const client = new CaseworkClient({ baseUrl: `http://127.0.0.1:${port}/` });
  await assert.rejects(
    client.description('one-call-secret', 'staff'),
    (error) => {
      assert.equal(error.kind, 'problem');
      assert.equal(error.code, 'review.future-safe');
      assert.equal(error.problemType, directResponses.problem.type);
      assert.equal(error.status, directResponses.problem.status);
      assert.equal(error.traceId, directResponses.problem.traceId);
      assert.equal(error.detail, undefined);
      assert.equal(error.message, 'Registry Casework refused the request');
      assert.equal(error.originalAttemptId, undefined);
      assert.equal(error.validation, undefined);
      assert.equal(error.outcomeUnknown, false);
      return true;
    },
  );
});

test('a revision that is not a whole number in the safe range is refused before HTTP', async () => {
  const { CaseworkClient, CaseworkClientError } = require('../client');
  const client = new CaseworkClient({ baseUrl: 'https://casework.example.invalid/' });
  const [token, profile, id, key] = ['token', 'staff', '00000000-0000-4000-8000-000000000001', 'key'];
  const calls = {
    approveReviewTaskGrant: (revision) => client.approveReviewTaskGrant(token, profile, id, revision, key, {}),
    claimReviewTask: (revision) => client.claimReviewTask(token, profile, id, revision, key),
    releaseReviewTask: (revision) => client.releaseReviewTask(token, profile, id, revision, key),
    assignReviewTask: (revision) => client.assignReviewTask(token, profile, id, revision, key, {}),
    delegateReviewTask: (revision) => client.delegateReviewTask(token, profile, id, revision, key, {}),
    saveReviewTaskDraft: (revision) => client.saveReviewTaskDraft(token, profile, id, revision, key, {}),
    deleteReviewTaskDraft: (revision) => client.deleteReviewTaskDraft(token, profile, id, revision, key),
    askApplicant: (revision) => client.askApplicant(token, profile, id, revision, key, {}),
    decideReviewTask: (revision) => client.decideReviewTask(token, profile, id, revision, key, {}),
    bootstrapDirectory: (revision) => client.bootstrapDirectory(token, profile, revision, key, {}),
    createAbsence: (revision) => client.createAbsence(token, profile, revision, key, {}),
    updateAbsence: (revision) => client.updateAbsence(token, profile, id, revision, key, {}),
    deleteAbsence: (revision) => client.deleteAbsence(token, profile, id, revision, key),
    updateDirectoryTeam: (revision) => client.updateDirectoryTeam(token, profile, 'team', revision, key, {}),
    holidayRevision: (revision) => client.holidayRevision(token, profile, 'office', revision),
  };
  // A 64-bit integer conversion would read 2.5 as revision 2 and NaN as revision 0.
  for (const [method, call] of Object.entries(calls)) {
    for (const revision of [-1, 2.5, 2 ** 53, NaN, Infinity]) {
      await assert.rejects(call(revision), (error) => {
        assert.ok(error instanceof CaseworkClientError, `${method} ${revision}`);
        assert.equal(error.kind, 'invalid-request', `${method} ${revision}`);
        assert.match(error.message, /the revision is outside/, `${method} ${revision}`);
        return true;
      });
    }
  }
});

test('native client refuses nested unsafe integers before HTTP and preserves safe numbers', async (context) => {
  const requests = [];
  const server = http.createServer((request, response) => {
    let bytes = '';
    request.on('data', (chunk) => { bytes += chunk; });
    request.on('end', () => {
      requests.push({ path: request.url, body: JSON.parse(bytes) });
      response.writeHead(201, {
        'content-type': 'application/json',
        traceparent: '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01',
      });
      response.end(fixtureStringify({
        itemId: '00000000-0000-4000-8000-000000000001',
        requesterReference: requests.at(-1).body.requesterReference,
        kind: requests.at(-1).body.kind,
        version: '1',
        display: requests.at(-1).body.display,
        state: 'open',
        revision: 1,
        kindPolicyDigest: `sha256:${'a'.repeat(64)}`,
        createdAt: '2026-09-11T00:00:00Z',
        updatedAt: '2026-09-11T00:00:00Z',
      }));
    });
  });
  await listen(server);
  context.after(() => new Promise((resolve) => server.close(resolve)));

  const { CaseworkClient: NativeCaseworkClient } = require('../index');
  const client = new NativeCaseworkClient({
    baseUrl: `http://127.0.0.1:${server.address().port}/`,
  });
  const document = { holidaySet: 'office', revision: Number.MAX_SAFE_INTEGER + 1, dates: [] };
  await assert.rejects(
    client.createHolidayRevision('synthetic-token', 'administrator', 'unsafe-revision', { document }),
    (error) => JSON.parse(error.message).kind === 'invalid-request',
  );
  const digest = `sha256:${'a'.repeat(64)}`;
  const review = {
    policy: { id: 'decision', version: '1', digest },
    subject: { source: 'standalone', type: 'batch', id: 'batch-1', version: '1', digest },
    requesterReference: 'batch-1',
    context: { mode: 'submitted', snapshot: { count: 1 } },
    resultConstraints: [],
  };
  await assert.rejects(
    client.createOrRecoverReviewRequest('synthetic-token', 'requester', 'review-array', review, digest),
    (error) => JSON.parse(error.message).kind === 'invalid-request',
  );
  await assert.rejects(
    client.createOrRecoverReviewRequest(
      'synthetic-token',
      'requester',
      'review-unsafe',
      { ...review, resultConstraints: { maximum: Number.MAX_SAFE_INTEGER + 1 } },
      digest,
    ),
    (error) => JSON.parse(error.message).kind === 'invalid-request',
  );
  assert.equal(requests.length, 0);
});

test('review cancellation sends the full accepted binding', async (context) => {
  let observed;
  const digest = `sha256:${'a'.repeat(64)}`;
  const requestId = '00000000-0000-4000-8000-000000000001';
  const accepted = {
    requestId,
    subject: { source: 'standalone', type: 'batch', id: 'batch-1', version: '1', digest },
    policy: { id: 'decision', version: '1', digest },
    submissionDigest: digest,
  };
  const server = http.createServer((request, response) => {
    let bytes = '';
    request.on('data', (chunk) => { bytes += chunk; });
    request.on('end', () => {
      observed = { path: request.url, body: JSON.parse(bytes) };
      response.writeHead(200, {
        'content-type': 'application/json',
        traceparent: '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01',
      });
      response.end(fixtureStringify({
        outcome: 'cancelled',
        result: {
          resultId: '10000000-0000-4000-8000-000000000001',
          ...accepted,
          status: 'cancelled',
          completedAt: '2026-09-20T00:00:00Z',
          availableUntil: '2026-10-20T00:00:00Z',
        },
      }));
    });
  });
  await listen(server);
  context.after(() => new Promise((resolve) => server.close(resolve)));

  const { CaseworkClient } = require('../client');
  const client = new CaseworkClient({ baseUrl: `http://127.0.0.1:${server.address().port}/` });
  const cancellation = { subject: accepted.subject, reason: 'No longer needed' };
  const result = await client.cancelReviewRequest(
    'synthetic-token', 'requester', accepted, 'cancel-1', cancellation,
  );

  assert.equal(result.value.outcome, 'cancelled');
  assert.equal(observed.path, `/v1/review-requests/${requestId}/cancel?accessProfile=requester`);
  assert.deepEqual(observed.body, cancellation);
});

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
}

function problemServer(problem) {
  return http.createServer((request, response) => {
    request.resume();
    request.on('end', () => {
      response.writeHead(problem.status, {
        'content-type': 'application/problem+json',
        traceparent: '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01',
      });
      response.end(JSON.stringify(problem));
    });
  });
}

// The canonical serializer is exercised by the Rust closure fixture. These
// language fixtures bind the same policy/dependency envelope with synthetic data.
function fixtureStringify(document) {
  if (document?.policyClosure) {
    const closure = document.policyClosure;
    const policy = {
      id: closure.identity.id, version: closure.identity.version,
      purpose: closure.purpose,
      context: closure.contextStrategy === 'source'
        ? { mode: 'current-source', provider: 'registry', contract: { id: 'registry-context', revision: POLICY_DIGEST, schemaDigest: POLICY_DIGEST } }
        : { mode: 'submitted' },
      stages: closure.stages, retention: closure.retention, displaySchema: closure.displaySchema,
      ...(closure.outcomes ? { outcomes: closure.outcomes } : {}),
    };
    const dependencies = { accessProfiles: [], queues: [], teams: [], clocks: [], calendars: [], contextProvider: null, taskTemplates: [], trustedProducers: [], inbox: { defaultPageSize: 25, maximumCandidateScan: 100, maximumSourceReads: 25, maximumConcurrentSourceReads: 4, pageDeadlineMilliseconds: 2000 } };
    const canonical = value => Array.isArray(value) ? value.map(canonical) : value && typeof value === 'object' ? Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])])) : value;
    // Outcome labels are presentation and stay out of the behavioral digest.
    const digested = policy.outcomes ? { ...policy, outcomes: policy.outcomes.map(outcome => ({ ...outcome, label: '' })) } : policy;
    const digest = 'sha256:' + require('node:crypto').createHash('sha256').update(JSON.stringify(canonical({ schema: 'registry-casework-review-policy/v1', policy: digested, dependencies }))).digest('hex');
    const { id, version, ...fields } = policy;
    document.policy = { id, version, digest };
    document.policyClosure = { identity: document.policy, ...fields, dependencies };
    document.context.mode = document.context.strategy === 'source' ? 'current-source' : 'submitted';
    delete document.context.strategy;
    if (document.context.projection) document.context.projection.binding = document.subject;
  }
  return JSON.stringify(document);
}

test('operator reads use Casework alone and preserve delivery filters', async (context) => {
  const requestId = '00000000-0000-4000-8000-000000000001';
  const eventId = '00000000-0000-4000-8000-000000000002';
  const createdAt = '2026-11-01T00:00:00Z';
  const review = { requestId, state: 'closed', createdAt };
  const delivery = {
    requestId, eventId, state: 'dead-lettered', attempts: 2,
    lastFailureClass: 'delivery_failed', completedAt: createdAt, updatedAt: createdAt,
  };
  const rows = new Map([
    ['/v1/operator/review-requests', { items: [review], nextCursor: requestId }],
    [`/v1/operator/review-requests/${requestId}`, review],
    ['/v1/operator/completion-deliveries', { items: [delivery] }],
    [`/v1/operator/completion-deliveries/${eventId}`, delivery],
  ]);
  const calls = [];
  const server = http.createServer((request, response) => {
    const url = new URL(request.url, 'http://fixture');
    calls.push({ url, headers: request.headers, method: request.method });
    response.writeHead(200, {
      'content-type': 'application/json',
      traceparent: '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01',
    });
    response.end(JSON.stringify(rows.get(url.pathname)));
  });
  await listen(server);
  context.after(() => new Promise((resolve) => server.close(resolve)));
  const { CaseworkClient } = require('../client');
  const client = new CaseworkClient({ baseUrl: `http://127.0.0.1:${server.address().port}/` });
  const auth = ['fixture', 'operator'];
  const reviews = await client.operatorReviewRequests(...auth, { state: 'closed', limit: 1 });
  assert.deepEqual(reviews.value, { items: [review], nextCursor: requestId });
  assert.deepEqual((await client.operatorReviewRequest(...auth, requestId)).value, review);
  const query = { requestId, minAgeSeconds: 300, state: 'dead-lettered' };
  assert.deepEqual((await client.completionDeliveries(...auth, query)).value, { items: [delivery] });
  assert.deepEqual((await client.completionDelivery(...auth, eventId)).value, delivery);
  for (const bad of [{ minAgeSeconds: -1 }, { state: 'closed' }, { limit: 101 }, { requestId: 'bad' }]) {
    await assert.rejects(client.completionDeliveries(...auth, bad), { kind: 'invalid-request' });
  }
  assert.equal(calls.length, 4);
  assert.deepEqual(Object.fromEntries(calls[2].url.searchParams), {
    ...query, minAgeSeconds: '300', accessProfile: 'operator',
  });
  for (const { url, headers, method } of calls) {
    assert.equal(method, 'GET');
    assert.equal(url.searchParams.get('accessProfile'), 'operator');
    assert.equal(headers['registry-source-profile'], undefined);
    assert.equal(headers['registry-source-authorization'], undefined);
  }
});

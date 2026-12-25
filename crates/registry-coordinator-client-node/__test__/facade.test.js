'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { inspect: inspectValue } = require('node:util');

const RUN_ID = '0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d';
const STATUS = {
  runId: RUN_ID,
  workflow: 'decision-follow-up',
  workflowRevision: 'sha256:0000000000000000000000000000000000000000000000000000000000000000',

  bindingDigest: 'sha256:binding',
  step: 'read-record',
  stepLabel: 'Read the record',
  state: 'running',
  outcome: null,
  output: null,
  failureCode: null,
  failurePath: null,
  admittedAt: '2026-10-10T01:00:00Z',
  deadlineAt: '2026-10-10T02:00:00Z',
  nextDueAt: '2026-10-10T01:01:00Z',
  uncertain: false,
  restoreReviewRequired: false,
  cancelRequested: false,
  authoredCancelRequested: false,
  office: null,
  revisionFinding: null,
  followUpResolvedBy: null,
  stoppedAt: null,
  workflowLabel: null,
  officeLabel: null,
  followUpRecordedAt: null,
  caseReference: null,
};
const INSPECTION = {
  run: STATUS,
  effects: [],
  waits: [],
  steps: [{
    step: 'read-record',
    state: 'waiting',
    generation: 1,
    attempt: 1,
    nextDueAt: '2026-10-10T01:01:00Z',
    leaseExpiresAt: null,
    commandPrepared: true,
    uncertain: true,
    receiptExpired: false,
    failureCode: null,
    failurePath: null,
  }],
  recovery: {
    retryAllowed: false,
    reason: 'evaluation-uncertain',
    operation: {
      id: 'evaluate-decision',
      version: 1,
      product: 'decision',
      effect: 'evaluation',
      keyRequirement: 'required',
      requiresPreparation: true,
      recovery: 'hold-after-dispatch',
      readReceipt: true,
    },
  },
};

const REASON_LOST = { reasonCode: 'response-lost' };
const REASON_WITHDRAWN = { reasonCode: 'request-withdrawn' };
const REASON_RECOVERED = { reasonCode: 'receiver-recovered', operatorReference: 'CHG-4821' };
const RETRY_SCHEDULED = { runId: RUN_ID, status: 'retry-scheduled' };
const TRACE_ID = '4bf92f3577b34da6a3ce929d0e0e4736';
const TRACEPARENT = `00-${TRACE_ID}-00f067aa0ba902b7-01`;

// A refusal as the runtime answers it: an RFC 9457 document whose trace
// matches the answer's traceparent.
function problem(status, code, { title = 'withheld', detail = 'withheld' } = {}) {
  return {
    status,
    document: {
      type: `https://id.registrystack.org/problems/registry-coordinator/${code.replace('.', '/')}`,
      title,
      status,
      detail,
      code,
      traceId: TRACE_ID,
    },
  };
}

const UNAVAILABLE = problem(503, 'service.unavailable');
const CONFLICT = problem(409, 'idempotency.key-reused');

function scripted(answers) {
  let next = 0;
  return () => answers[Math.min(next++, answers.length - 1)];
}

async function serve(context, answer) {
  const requests = [];
  const server = http.createServer((request, response) => {
    let body = '';
    request.on('data', (chunk) => { body += chunk; });
    request.on('end', () => {
      requests.push({ method: request.method, path: request.url, headers: request.headers, body });
      const { status, document, posture, contentType = status === 200 ? 'application/json' : 'application/problem+json' } = answer(request);
      if (posture) response.setHeader('registry-posture', posture);
      response.writeHead(status, { 'content-type': contentType, traceparent: TRACEPARENT });
      response.end(JSON.stringify(document));
    });
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  context.after(() => new Promise((resolve) => server.close(resolve)));
  return { baseUrl: `http://127.0.0.1:${server.address().port}/`, requests };
}

test('facade exports the maintained client and mapped error', () => {
  const client = require('../client');
  assert.equal(typeof client.CoordinatorClient, 'function');
  assert.equal(typeof client.CoordinatorClientError, 'function');
});

test('start accepts a development peer and preserves the caller token, key, and input', async (context) => {
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document: STATUS, posture: 'development' }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });
  const request = { workflow: 'decision-follow-up', "workflowRevision": "sha256:0000000000000000000000000000000000000000000000000000000000000000", input: { record: 'case-42', priority: 2 } };

  assert.deepEqual(
    await client.start('one-call-secret', 'admission-42', request),
    { kind: 'complete', value: STATUS },
  );
  assert.equal(requests.length, 1);
  assert.equal(requests[0].method, 'POST');
  assert.equal(requests[0].path, '/v1/runs');
  assert.equal(requests[0].headers.authorization, 'Bearer one-call-secret');
  assert.equal(requests[0].headers['idempotency-key'], 'admission-42');
  assert.equal(requests[0].headers['content-type'], 'application/json');
  assert.deepEqual(JSON.parse(requests[0].body), request);
});

test('status, inspect, and reconcile use only the requested run routes', async (context) => {
  const { baseUrl, requests } = await serve(context, (request) => ({
    status: 200,
    document: request.url.endsWith('/inspect') || request.url.endsWith('/reconcile') ? INSPECTION : STATUS,
  }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });

  assert.deepEqual(await client.status('read-secret', RUN_ID), { kind: 'complete', value: STATUS });
  assert.deepEqual(await client.inspect('inspect-secret', RUN_ID), { kind: 'complete', value: INSPECTION });
  assert.deepEqual(
    await client.reconcile('reconcile-secret', RUN_ID, { reasonCode: 'response-lost', operatorReference: 'INC-4821' }),
    { kind: 'complete', value: INSPECTION },
  );
  assert.deepEqual(requests.map(({ method, path }) => [method, path]), [
    ['GET', `/v1/runs/${RUN_ID}`],
    ['GET', `/v1/runs/${RUN_ID}/inspect`],
    ['POST', `/v1/runs/${RUN_ID}/reconcile`],
  ]);
  assert.deepEqual(JSON.parse(requests[2].body), { reasonCode: 'response-lost', operatorReference: 'INC-4821' });
});

test('office actions send one bounded request each and return the linked run only for acceptance', async (context) => {
  const child = { ...STATUS, runId: '7b7d2950-da90-493d-80fa-6f6ed2c7fa90' };
  const reminder = { step: STATUS.step, visit: 2, state: 'accepted', recordedAt: STATUS.deadlineAt };
  const confirmed = { ...INSPECTION, reminders: [reminder] };
  const followUp = {
    office: 'permits', work: 'Check the original request', resolution: 'recorded-reference',
    recordedAt: STATUS.admittedAt, resolvedAt: STATUS.deadlineAt, resolvedBy: 'person',
  };
  const closed = { ...INSPECTION, run: { ...STATUS, state: 'expired', nextDueAt: null }, followUp };
  const recorded = { ...closed, followUp: { ...followUp, resolution: 'source-confirmation-required' } };
  const untold = { ...confirmed, reminders: confirmed.reminders.map(entry => ({ ...entry, state: 'unknown', resolvedAt: STATUS.deadlineAt, resolvedBy: 'person' })) };
  const replies = [confirmed, untold, closed, child, recorded, recorded];
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document: replies.shift() }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });
  assert.deepEqual(await client.reconcileReminder('token', RUN_ID, STATUS.step, 2, REASON_LOST),
    { kind: 'complete', value: confirmed });
  assert.deepEqual(await client.settleReminder('token', RUN_ID, STATUS.step, 2, 'INC-0'), { kind: 'complete', value: untold });
  assert.deepEqual(await client.resolveFollowUp('token', RUN_ID, 'INC-1'), { kind: 'complete', value: closed });
  assert.deepEqual(await client.acceptLateDecision('token', RUN_ID, 'INC-2'), { kind: 'complete', value: child });
  assert.deepEqual(await client.resolveLateDecision('token', RUN_ID, 'INC-3', 'INC-4'),
    { kind: 'complete', value: recorded });
  assert.deepEqual(await client.confirmFollowUp('token', RUN_ID, 'settled-out-of-band'),
    { kind: 'complete', value: recorded });
  assert.deepEqual(requests.map(({ method, path, body }) => [method, path, JSON.parse(body)]), [
    ['POST', `/v1/runs/${RUN_ID}/reconcile-reminder`, { step: STATUS.step, visit: 2, ...REASON_LOST }],
    ['POST', `/v1/runs/${RUN_ID}/settle-reminder`, { step: STATUS.step, visit: 2, reasonCode: 'settled-out-of-band', operatorReference: 'INC-0' }],
    ['POST', `/v1/runs/${RUN_ID}/resolve-follow-up`, { reasonCode: 'settled-out-of-band', operatorReference: 'INC-1' }],
    ['POST', `/v1/runs/${RUN_ID}/accept-late-decision`, { reasonCode: 'other', operatorReference: 'INC-2' }],
    ['POST', `/v1/runs/${RUN_ID}/resolve-late-decision`, { outcomeReference: 'INC-3', noticeReference: 'INC-4' }],
    ['POST', `/v1/runs/${RUN_ID}/confirm-follow-up`, { reasonCode: 'settled-out-of-band' }],
  ]);
});

test('office actions refuse unsafe selectors locally and never treat missing confirmation as success', async (context) => {
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document: INSPECTION }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });
  const lookup = (visit, reason = REASON_LOST) => client.reconcileReminder('token', RUN_ID, STATUS.step, visit, reason);
  let accessed = false;
  for (const call of [
    ...[true, 0, -1, 1.5, 257, 65537, 2 ** 32 + 1, NaN, Infinity].map(visit => () => lookup(visit)),
    () => lookup(1, { get reasonCode() { accessed = true; return 'incident'; } }),
    () => client.settleReminder('token', RUN_ID, STATUS.step, 1.5, 'INC-1'),
    () => client.settleReminder('token', RUN_ID, STATUS.step, 1, 'invalid reference'),
    () => client.resolveFollowUp('token', RUN_ID, 'invalid reference'),
    () => client.acceptLateDecision('token', RUN_ID, ''),
    () => client.resolveLateDecision('token', RUN_ID, 'INC-1', 'INC-1'),
    () => client.confirmFollowUp('token', RUN_ID, 'other'),
    () => client.confirmFollowUp('token', RUN_ID, 'unknown-reason'),
  ]) {
    await assert.rejects(async () => call(), error => error.kind === 'invalid-request');
  }
  assert.equal(accessed, false);
  assert.equal(requests.length, 0);
  await assert.rejects(async () => lookup(1), error => error.kind === 'protocol' && error.outcomeUnknown);
  assert.equal(requests.length, 1);
});

test('inspect preserves open follow-up and reminder history without extra source fields', async (context) => {
  const followUp = {
    office: 'permits', work: 'Check the original request', resolution: 'source-confirmation-required',
    recordedAt: STATUS.deadlineAt, resolvedAt: null, requestLink: 'https://casework.example.invalid/requests/42',
    continuation: '7b7d2950-da90-493d-80fa-6f6ed2c7fa90', noticeRequired: true, requestMayBeOpen: true,
  };
  const reminder = { step: 'await-review', visit: 1, state: 'unknown', recordedAt: '2026-10-10T01:30:00Z' };
  const document = {
    ...INSPECTION,
    run: { ...STATUS, step: reminder.step, stepLabel: 'Await review', state: 'expired', nextDueAt: null },
    steps: [{ ...INSPECTION.steps[0], step: reminder.step, nextDueAt: null }],
    followUp: { ...followUp, reference: 'protected-reference' },
    reminders: [{ ...reminder, destination: 'protected-destination' }],
  };
  const { baseUrl } = await serve(context, () => ({ status: 200, document }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });

  assert.deepEqual(await client.inspect('token', RUN_ID), {
    kind: 'complete', value: { ...document, followUp, reminders: [reminder] },
  });
});

test('inspect preserves the reconcile instruction for an uncertain linked write without retrying', async (context) => {
  const operation = {
    id: 'breg.invoke-action/v1', version: 1, product: 'breg', effect: 'mutation',
    keyRequirement: 'required', requiresPreparation: true, recovery: 'same-command', readReceipt: false,
  };
  const step = 'approve';
  const document = {
    ...INSPECTION,
    run: { ...STATUS, step, stepLabel: 'Approve', state: 'attention', uncertain: true, nextDueAt: null },
    steps: [{ ...INSPECTION.steps[0], step, state: 'unknown', nextDueAt: null }],
    effects: [{ step, operation, operationRevision: 'sha256:' + '1'.repeat(64), state: 'unknown' }],
    recovery: { retryAllowed: false, reason: 'mutation-uncertain', nextAction: 'reconcile', operation },
  };
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });
  assert.deepEqual(await client.inspect('token', RUN_ID), { kind: 'complete', value: document });
  assert.deepEqual(requests.map(({ method, path }) => [method, path]), [['GET', `/v1/runs/${RUN_ID}/inspect`]]);
});

test('inspect carries the records and date behind a held step and drops an unknown member in them', async (context) => {
  const held = {
    ...INSPECTION.steps[0],
    failureCode: 'in-force-ambiguous',
    holdDetail: { date: '2026-06-05', recordIds: ['licence-a1', 'licence-a2'] },
  };
  const document = { ...INSPECTION, steps: [held] };
  const unknown = {
    ...INSPECTION,
    steps: [{ ...held, holdDetail: { ...held.holdDetail, value: 'protected-detail-canary' } }],
  };
  const answers = [document, unknown];
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document: answers.shift() }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });

  assert.deepEqual(await client.inspect('token', RUN_ID), { kind: 'complete', value: document });
  const kept = await client.inspect('token', RUN_ID);
  assert.deepEqual(kept, { kind: 'complete', value: document });
  assert.doesNotMatch(JSON.stringify(kept), /protected-detail-canary/);
  assert.equal(requests.length, 2);
});

test('every run response rejects an unknown effective state without disclosing it', async (context) => {
  const run = { ...STATUS, state: 'protected-state-canary' };
  const { baseUrl, requests } = await serve(context, (request) => ({
    status: 200,
    document: request.url.endsWith('/inspect') || request.url.endsWith('/reconcile')
      ? { ...INSPECTION, run }
      : request.url.includes('?limit=') ? { runs: [run] } : run,
  }));
  const { CoordinatorClient, CoordinatorClientError } = require('../client');
  const client = new CoordinatorClient({ baseUrl });
  const calls = [
    () => client.start('token', 'original-admission', { workflow: STATUS.workflow, workflowRevision: STATUS.workflowRevision, input: {} }),
    () => client.status('token', RUN_ID),
    () => client.cancel('token', RUN_ID, REASON_WITHDRAWN),
    () => client.inspect('token', RUN_ID),
    () => client.reconcile('token', RUN_ID, REASON_LOST),
    () => client.list('token', 1),
  ];
  for (const call of calls) {
    const before = requests.length;
    await assert.rejects(call, (error) => {
      assert.ok(error instanceof CoordinatorClientError);
      assert.equal(error.kind, 'protocol');
      assert.equal(error.protocolFailure, 'body');
      assert.doesNotMatch(inspectValue(error), /protected-state-canary/);
      return true;
    });
    assert.equal(requests.length, before + 1);
  }
});

test('every run response rejects a nil identity with an unknown outcome and one send', async (context) => {
  const nil = '00000000-0000-0000-0000-000000000000';
  const run = { ...STATUS, runId: nil };
  const { baseUrl, requests } = await serve(context, (request) => ({
    status: 200,
    document: request.url.endsWith('/inspect') || request.url.endsWith('/reconcile')
      ? { ...INSPECTION, run }
      : request.url.endsWith('/retry-same') ? { ...RETRY_SCHEDULED, runId: nil }
        : request.url.includes('?limit=') ? { runs: [run] } : run,
  }));
  const { CoordinatorClient, CoordinatorClientError } = require('../client');
  const client = new CoordinatorClient({ baseUrl });
  for (const call of [
    () => client.start('token-canary', 'original-admission', { workflow: STATUS.workflow, workflowRevision: STATUS.workflowRevision, input: {} }),
    () => client.status('token-canary', nil),
    () => client.cancel('token-canary', nil, REASON_WITHDRAWN),
    () => client.inspect('token-canary', nil),
    () => client.reconcile('token-canary', nil, REASON_LOST),
    () => client.retrySame('token-canary', nil, REASON_LOST),
    () => client.list('token-canary', 1),
  ]) {
    const before = requests.length;
    await assert.rejects(call, (error) => {
      assert.ok(error instanceof CoordinatorClientError);
      assert.equal(error.kind, 'protocol');
      assert.equal(error.protocolFailure, 'body');
      assert.equal(error.status, 200);
      assert.equal(error.outcomeUnknown, true);
      assert.doesNotMatch(inspectValue(error), /token-canary|original-admission/);
      return true;
    });
    assert.equal(requests.length, before + 1);
  }
});

test('reconcile returns what the receipt check found', async (context) => {
  let document;
  const { baseUrl } = await serve(context, () => ({ status: 200, document }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });
  for (const receiptCheck of [
    { result: 'confirmed', lasting: false },
    { result: 'not-confirmed', lasting: false },
    { result: 'still-unknown', lasting: false },
    { result: 'unavailable', lasting: true },
  ]) {
    document = {
      ...INSPECTION,
      steps: [{ ...INSPECTION.steps[0], connection: 'notices' }],
      receiptCheck,
    };
    assert.deepEqual(
      await client.reconcile('token-canary', RUN_ID, REASON_LOST),
      { kind: 'complete', value: document },
    );
  }
});

test('every run status response requires a deadline after admission', async (context) => {
  let run;
  const { baseUrl, requests } = await serve(context, (request) => ({
    status: 200,
    document: request.url.endsWith('/inspect') || request.url.endsWith('/reconcile')
      ? { ...INSPECTION, run }
      : request.url.includes('?limit=') ? { runs: [run] }
        // The runtime marks every run its cancellation stops.
        : request.url.endsWith('/cancel') ? { ...run, cancelRequested: true } : run,
  }));
  const { CoordinatorClient, CoordinatorClientError } = require('../client');
  const client = new CoordinatorClient({ baseUrl });
  for (const [deadlineAt, valid] of [
    [STATUS.admittedAt, false], ['2026-10-10T00:59:59Z', false], [STATUS.deadlineAt, true],
  ]) {
    run = { ...STATUS, deadlineAt };
    for (const [call, document] of [
      [() => client.start('token-canary', 'original-admission', { workflow: STATUS.workflow, workflowRevision: STATUS.workflowRevision, input: {} }), run],
      [() => client.status('token-canary', RUN_ID), run],
      [() => client.cancel('token-canary', RUN_ID, REASON_WITHDRAWN), { ...run, cancelRequested: true }],
      [() => client.inspect('token-canary', RUN_ID), { ...INSPECTION, run }],
      [() => client.reconcile('token-canary', RUN_ID, REASON_LOST), { ...INSPECTION, run }],
      [() => client.list('token-canary', 1), { runs: [run] }],
    ]) {
      const before = requests.length;
      if (valid) {
        assert.deepEqual(await call(), { kind: 'complete', value: document });
      } else {
        await assert.rejects(call, (error) => {
          assert.ok(error instanceof CoordinatorClientError);
          assert.equal(error.kind, 'protocol');
          assert.equal(error.protocolFailure, 'body');
          assert.equal(error.status, 200);
          assert.equal(error.outcomeUnknown, true);
          assert.doesNotMatch(inspectValue(error), /token-canary|original-admission/);
          return true;
        });
      }
      assert.equal(requests.length, before + 1);
    }
  }
});

test('inspect and reconcile preserve consistent recovery decisions and reject contradictions', async (context) => {
  let document;
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });
  for (const operation of [undefined, INSPECTION.recovery.operation]) {
    for (const [retryAllowed, reason, valid] of [
      [true, null, true], [false, 'evaluation-uncertain', true],
      [true, 'evaluation-uncertain', false], [false, null, false],
    ]) {
      document = { ...INSPECTION, recovery: { retryAllowed, reason, ...(operation && { operation }) } };
      for (const call of [() => client.inspect('token', RUN_ID), () => client.reconcile('token', RUN_ID, REASON_LOST)]) {
        const before = requests.length;
        if (valid) {
          assert.deepEqual(await call(), { kind: 'complete', value: document });
        } else {
          await assert.rejects(call, (error) => {
            assert.equal(error.kind, 'protocol');
            assert.equal(error.protocolFailure, 'body');
            assert.equal(error.status, 200);
            assert.equal(error.outcomeUnknown, true);
            return true;
          });
        }
        assert.equal(requests.length, before + 1);
      }
    }
  }
});

test('inspect preserves optional retry authority and refuses null', async (context) => {
  let document;
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });

  for (const [present, retryAuthorized] of [[false, undefined], [true, false], [true, true]]) {
    const recovery = { ...INSPECTION.recovery };
    if (present) recovery.retryAuthorized = retryAuthorized;
    document = { ...INSPECTION, recovery };
    assert.deepEqual(await client.inspect('token', RUN_ID), { kind: 'complete', value: document });
  }

  document = { ...INSPECTION, recovery: { ...INSPECTION.recovery, retryAuthorized: null } };
  await assert.rejects(client.inspect('token', RUN_ID), (error) => {
    assert.equal(error.kind, 'protocol');
    assert.equal(error.protocolFailure, 'body');
    return true;
  });
  assert.equal(requests.length, 4);
});

test('inspect and reconcile validate wait budgets and preserve exhausted waits', async (context) => {
  let document;
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });
  for (const [minimumIntervalSeconds, observations, observationLimit, valid] of [
    [30, 0, 1, true], [86400, 1, 1, true],
    [29, 0, 1, false], [86401, 0, 1, false],
    [30, 0, 0, false], [30, 2, 1, false],
  ]) {
    const observing = { ...INSPECTION.steps[0], step: 'observe', state: 'pending', uncertain: false, failureCode: null };
    document = { ...INSPECTION, steps: [...INSPECTION.steps, observing], waits: [{
      step: 'observe', acceptedStep: 'submit', completion: 'result',
      completionRevision: STATUS.workflowRevision,
      timeoutAt: STATUS.deadlineAt, nextObservationAt: null, notBefore: STATUS.admittedAt,
      minimumIntervalSeconds, observations, observationLimit,
    }] };
    for (const call of [() => client.inspect('token-canary', RUN_ID), () => client.reconcile('token-canary', RUN_ID, REASON_LOST)]) {
      const before = requests.length;
      if (valid) {
        assert.deepEqual(await call(), { kind: 'complete', value: document });
      } else {
        await assert.rejects(call, (error) => {
          assert.equal(error.kind, 'protocol');
          assert.equal(error.protocolFailure, 'body');
          assert.equal(error.status, 200);
          assert.equal(error.outcomeUnknown, true);
          assert.doesNotMatch(inspectValue(error), /token-canary/);
          return true;
        });
      }
      assert.equal(requests.length, before + 1);
    }
  }
});

test('inspect returns what the last Proposal read showed and the request link', async (context) => {
  let document;
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });
  const observation = {
    state: 'draft', turn: 'party', submissionVersion: 1, handoffRefusal: 'verification-failed',
    observedAt: STATUS.admittedAt, stateSince: STATUS.admittedAt,
  };
  const observing = { ...INSPECTION.steps[0], step: 'observe', state: 'pending', uncertain: false, failureCode: null };
  const wait = {
    step: 'observe', acceptedStep: 'submit', completion: 'proposal',
    completionRevision: STATUS.workflowRevision,
    timeoutAt: STATUS.deadlineAt, nextObservationAt: null, notBefore: STATUS.admittedAt,
    minimumIntervalSeconds: 30, observations: 1, observationLimit: 4,
    lastObservation: observation, requestLink: 'https://breg.example.invalid/requests/one',
  };
  document = { ...INSPECTION, steps: [...INSPECTION.steps, observing], waits: [wait] };
  assert.deepEqual(await client.inspect('token-canary', RUN_ID), { kind: 'complete', value: document });

  const expected = document;
  document = { ...document, waits: [{ ...wait, lastObservation: { ...observation, applicant: 'protected-canary' } }] };
  const kept = await client.inspect('token-canary', RUN_ID);
  assert.deepEqual(kept, { kind: 'complete', value: expected });
  assert.doesNotMatch(JSON.stringify(kept), /protected-canary/);
  assert.equal(requests.length, 2);
});

test('run status requires coherent terminal evidence and preserves restore review', async (context) => {
  let run;
  const { baseUrl, requests } = await serve(context, (request) => ({
    status: 200,
    document: request.url.endsWith('/inspect') || request.url.endsWith('/reconcile')
      ? { ...INSPECTION, run }
      : request.url.includes('?limit=') ? { runs: [run] }
        // The runtime marks every run its cancellation stops.
        : request.url.endsWith('/cancel') ? { ...run, cancelRequested: true } : run,
  }));
  const { CoordinatorClient, CoordinatorClientError } = require('../client');
  const client = new CoordinatorClient({ baseUrl });
  const cases = [
    ['finished', 'completed', null, false, true],
    ['finished', 'completed', { accepted: true }, false, true],
    ['finished', 'completed', false, false, true],
    ['finished', null, null, false, false],
    ['finished', null, { value: 'output-canary' }, false, false],
    ['attention', 'completed', { accepted: true }, true, true],
    ['attention', 'completed', null, true, true],
    ['attention', null, null, true, true],
    ['attention', null, { value: 'output-canary' }, true, false],
    ['running', 'outcome-canary', null, true, false],
  ];
  for (const state of ['running', 'failed', 'cancelled', 'cancelled-after-effect', 'expired', 'attention', 'cancel-requested']) {
    cases.push([state, null, null, false, true]);
    cases.push([state, 'outcome-canary', null, false, false]);
    cases.push([state, null, { value: 'output-canary' }, false, false]);
  }
  for (const [state, outcome, output, restoreReviewRequired, valid] of cases) {
    run = { ...STATUS, state, outcome, output, restoreReviewRequired };
    for (const [call, document] of [
      [() => client.start('token-canary', 'original-admission', { workflow: STATUS.workflow, workflowRevision: STATUS.workflowRevision, input: {} }), run],
      [() => client.status('token-canary', RUN_ID), run],
      [() => client.cancel('token-canary', RUN_ID, REASON_WITHDRAWN), { ...run, cancelRequested: true }],
      [() => client.inspect('token-canary', RUN_ID), { ...INSPECTION, run }],
      [() => client.reconcile('token-canary', RUN_ID, REASON_LOST), { ...INSPECTION, run }],
      [() => client.list('token-canary', 1), { runs: [run] }],
    ]) {
      const before = requests.length;
      if (valid) {
        assert.deepEqual(await call(), { kind: 'complete', value: document });
      } else {
        await assert.rejects(call, (error) => {
          assert.ok(error instanceof CoordinatorClientError);
          assert.equal(error.kind, 'protocol');
          assert.equal(error.protocolFailure, 'body');
          assert.equal(error.status, 200);
          assert.equal(error.outcomeUnknown, true);
          assert.doesNotMatch(inspectValue(error), /token-canary|outcome-canary|output-canary/);
          return true;
        });
      }
      assert.equal(requests.length, before + 1);
    }
  }
});

test('run and step failure paths reject malformed pointers without resending', async (context) => {
  let document;
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });
  for (const failurePath of ['protected-field-canary', '#/field', '/~', '/~2', '/x~0~']) {
    const run = { ...STATUS, failurePath };
    const inspection = { ...INSPECTION, run };
    const stepInspection = { ...INSPECTION, steps: [{ ...INSPECTION.steps[0], failurePath }] };
    for (const [answer, call] of [
      [run, () => client.start('token-canary', 'attempt-1', { workflow: STATUS.workflow, workflowRevision: STATUS.workflowRevision, input: {} })],
      [run, () => client.status('token-canary', RUN_ID)],
      [run, () => client.cancel('token-canary', RUN_ID, REASON_LOST)],
      [inspection, () => client.inspect('token-canary', RUN_ID)],
      [inspection, () => client.reconcile('token-canary', RUN_ID, REASON_LOST)],
      [{ runs: [run] }, () => client.list('token-canary', 1)],
      [stepInspection, () => client.inspect('token-canary', RUN_ID)],
      [stepInspection, () => client.reconcile('token-canary', RUN_ID, REASON_LOST)],
    ]) {
      document = answer;
      const before = requests.length;
      await assert.rejects(call, (error) => {
        assert.equal(error.kind, 'protocol');
        assert.equal(error.protocolFailure, 'body');
        assert.equal(error.status, 200);
        assert.equal(error.outcomeUnknown, true);
        assert.doesNotMatch(inspectValue(error), /protected-field-canary|token-canary/);
        return true;
      });
      assert.equal(requests.length, before + 1);
    }
  }
});

test('a run and step status carry the failure path a refused call input names', async (context) => {
  for (const member of ['/recordId', '', '/', '//', '/a~1b/~0c/~01', '/設備/line\nbreak/\u0000', `/${'x'.repeat(512)}`, null, undefined]) {
    const expected = member ?? null;
    const run = { ...STATUS };
    const step = { ...INSPECTION.steps[0] };
    delete run.failurePath;
    delete step.failurePath;
    if (member !== undefined) {
      run.failurePath = member;
      step.failurePath = member;
    }
    const { baseUrl } = await serve(context, (request) => ({
      status: 200,
      document: request.url.endsWith('/inspect') ? { ...INSPECTION, run, steps: [step] } : run,
    }));
    const { CoordinatorClient } = require('../client');
    const client = new CoordinatorClient({ baseUrl });

    const status = await client.status('read-secret', RUN_ID);
    const inspection = await client.inspect('inspect-secret', RUN_ID);
    assert.equal(status.kind, 'complete');
    assert.equal(inspection.kind, 'complete');
    assert.equal(status.value.failurePath, expected);
    assert.equal(inspection.value.run.failurePath, expected);
    assert.equal(inspection.value.steps[0].failurePath, expected);
  }
});

test('list, retrySame, and cancel use only their exact routes and carry no key', async (context) => {
  const { baseUrl, requests } = await serve(context, (request) => {
    if (request.url.endsWith('/retry-same')) return { status: 200, document: RETRY_SCHEDULED };
    if (request.url.endsWith('/cancel')) return { status: 200, document: { ...STATUS, cancelRequested: true } };
    return { status: 200, document: { runs: [STATUS] } };
  });
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });

  assert.deepEqual(await client.list('list-secret', 5), { kind: 'complete', value: { runs: [STATUS] } });
  assert.deepEqual(
    await client.retrySame('retry-secret', RUN_ID, REASON_RECOVERED),
    { kind: 'complete', value: RETRY_SCHEDULED },
  );
  assert.deepEqual(
    await client.cancel('cancel-secret', RUN_ID, REASON_WITHDRAWN),
    { kind: 'complete', value: { ...STATUS, cancelRequested: true } },
  );
  assert.deepEqual(requests.map(({ method, path }) => [method, path]), [
    ['GET', '/v1/runs?limit=5'],
    ['POST', `/v1/runs/${RUN_ID}/retry-same`],
    ['POST', `/v1/runs/${RUN_ID}/cancel`],
  ]);
  assert.equal(requests[0].headers.authorization, 'Bearer list-secret');
  assert.deepEqual(JSON.parse(requests[1].body), REASON_RECOVERED);
  assert.deepEqual(JSON.parse(requests[2].body), REASON_WITHDRAWN);
  for (const sent of requests) assert.equal(sent.headers['idempotency-key'], undefined);
});

test('retrySameIf sends the expected step and generation exactly once', async (context) => {
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document: RETRY_SCHEDULED }));
  const { CoordinatorClient, CoordinatorClientError } = require('../client');
  const client = new CoordinatorClient({ baseUrl });
  const expected = { step: 'read-record', generation: 7 };

  assert.deepEqual(
    await client.retrySameIf('retry-secret', RUN_ID, REASON_RECOVERED, expected),
    { kind: 'complete', value: RETRY_SCHEDULED },
  );
  const named = { ...expected, code: 'caller-changed' };
  await client.retrySameIf('retry-secret', RUN_ID, REASON_RECOVERED, named);
  assert.equal(requests.length, 2);
  assert.deepEqual(JSON.parse(requests[0].body), { ...REASON_RECOVERED, expected });
  assert.deepEqual(JSON.parse(requests[1].body), { ...REASON_RECOVERED, expected: named });

  for (const invalid of [
    null,
    ['read-record', 7],
    { step: 'read-record' },
    { generation: 7 },
    { step: 'read-record', generation: 1, code: null },
    { step: 'read-record', generation: 1, code: 'has space' },
    { step: '', generation: 1 },
    { step: 'has space', generation: 1 },
    { step: 's'.repeat(65), generation: 1 },
    { step: 'read-record', generation: 0 },
    { step: 'read-record', generation: -1 },
    { step: 'read-record', generation: 1.5 },
    { step: 'read-record', generation: Number.MAX_SAFE_INTEGER + 1 },
    { step: 'read-record', generation: 1, extra: true },
  ]) {
    await assert.rejects(
      async () => client.retrySameIf('retry-secret', RUN_ID, REASON_RECOVERED, invalid),
      (error) => error instanceof CoordinatorClientError && error.kind === 'invalid-request',
    );
  }
  assert.equal(requests.length, 2);
});

test('cancelIf sends the inspected state exactly once', async (context) => {
  const cancelled = { ...STATUS, cancelRequested: true };
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document: cancelled }));
  const { CoordinatorClient, CoordinatorClientError } = require('../client');
  const client = new CoordinatorClient({ baseUrl });
  const expected = { step: 'read-record', generation: 7, held: true };

  assert.deepEqual(
    await client.cancelIf('cancel-secret', RUN_ID, REASON_WITHDRAWN, expected),
    { kind: 'complete', value: cancelled },
  );
  assert.equal(requests.length, 1);
  assert.equal(requests[0].path.endsWith(`/v1/runs/${RUN_ID}/cancel`), true);
  assert.deepEqual(JSON.parse(requests[0].body), { ...REASON_WITHDRAWN, expected });

  for (const invalid of [
    null,
    ['read-record', 7, false],
    { step: 'read-record', generation: 7 },
    { step: 'has space', generation: 1, held: false },
    { step: 'read-record', generation: 0, held: false },
    { step: 'read-record', generation: 1, held: 'no' },
    { step: 'read-record', generation: 1, held: false, extra: true },
    { step: 'read-record', generation: 1, held: false, attempt: 1, checked: 'nobody' },
    { step: 'read-record', generation: 1, held: false, attempt: 1, checked: null },
    { step: 'read-record', generation: 1, held: false, attempt: 1 },
  ]) {
    await assert.rejects(
      async () => client.cancelIf('cancel-secret', RUN_ID, REASON_WITHDRAWN, invalid),
      (error) => error instanceof CoordinatorClientError && error.kind === 'invalid-request',
    );
  }
  assert.equal(requests.length, 1);
});

test('cancelIf with checked needs an operator reference and the attempt', async (context) => {
  const cancelled = { ...STATUS, state: 'cancelled-after-effect' };
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document: cancelled }));
  const { CoordinatorClient, CoordinatorClientError } = require('../client');
  const client = new CoordinatorClient({ baseUrl });
  const expected = { step: 'read-record', generation: 7, held: false, checked: 'receiver', attempt: 2 };
  const looked = { reasonCode: 'settled-out-of-band' };

  await assert.rejects(
    async () => client.cancelIf('cancel-secret', RUN_ID, looked, expected),
    (error) => error instanceof CoordinatorClientError && error.kind === 'invalid-request',
  );
  looked.operatorReference = 'TKT-1482';
  const { attempt, ...withoutAttempt } = expected;
  for (const half of [
    withoutAttempt,
    { ...withoutAttempt, attempt: null },
    { ...withoutAttempt, attempt: -attempt },
    { ...withoutAttempt, attempt: attempt + 0.5 },
  ]) {
    await assert.rejects(
      async () => client.cancelIf('cancel-secret', RUN_ID, looked, half),
      (error) => error instanceof CoordinatorClientError && error.kind === 'invalid-request',
    );
  }
  await client.cancelIf('cancel-secret', RUN_ID, looked, expected);
  assert.equal(requests.length, 1);
  assert.deepEqual(JSON.parse(requests[0].body), { ...looked, expected });
});

test('a list limit outside one to one hundred fails before I/O', async (context) => {
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document: { runs: [] } }));
  const { CoordinatorClient, CoordinatorClientError } = require('../client');
  const client = new CoordinatorClient({ baseUrl });

  for (const limit of [0, 101, -1, 1.5, 4_294_967_296, Number.NaN, Infinity, '5']) {
    await assert.rejects(async () => client.list('secret', limit), (error) => {
      assert.ok(error instanceof CoordinatorClientError, `${limit}`);
      assert.equal(error.kind, 'invalid-request', `${limit}`);
      assert.equal(error.outcomeUnknown, false);
      return true;
    });
  }
  assert.equal(requests.length, 0);
  assert.deepEqual(await client.list('secret', 1), { kind: 'complete', value: { runs: [] } });
  assert.deepEqual(await client.list('secret', 100), { kind: 'complete', value: { runs: [] } });
  assert.equal(requests.length, 2);
});

test('list preserves the opaque cursor and state and attention filters', async (context) => {
  const attentionStatus = { ...STATUS, state: 'attention' };
  const { baseUrl, requests } = await serve(context, () => ({
    status: 200,
    document: { runs: [attentionStatus], nextCursor: 'cursor-next' },
  }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });

  assert.deepEqual(
    await client.list('secret', 1, { cursor: 'cursor-before', state: 'attention', attention: true }),
    { kind: 'complete', value: { runs: [attentionStatus], nextCursor: 'cursor-next' } },
  );
  assert.equal(
    requests[0].path,
    '/v1/runs?limit=1&cursor=cursor-before&state=attention&attention=true',
  );
  await assert.rejects(
    async () => client.list('secret', 20, { state: 'waiting' }),
    (error) => error.kind === 'invalid-request',
  );
  assert.equal(requests.length, 1);
});

test('list forwards the Proposal and turn filters', async (context) => {
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document: { runs: [STATUS] } }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });

  assert.deepEqual(
    await client.list('secret', 1, { proposal: RUN_ID, turn: 'official' }),
    { kind: 'complete', value: { runs: [STATUS] } },
  );
  assert.equal(requests[0].path, `/v1/runs?limit=1&proposal=${RUN_ID}&turn=official`);
  for (const [proposal, turn] of [['not-a-proposal', null], [null, 'someone'], [null, 'Official']]) {
    await assert.rejects(
      async () => client.list('secret', 20, { proposal, turn }),
      (error) => error.kind === 'invalid-request',
    );
  }
  assert.equal(requests.length, 1);
});

test('list forwards the outcome filter and refuses a name no workflow could declare', async (context) => {
  const FINISHED = { ...STATUS, state: 'finished', outcome: 'needs_review-2' };
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document: { runs: [FINISHED] } }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });

  assert.deepEqual(
    await client.list('secret', 1, { state: 'finished', outcome: 'needs_review-2' }),
    { kind: 'complete', value: { runs: [FINISHED] } },
  );
  assert.equal(requests[0].path, '/v1/runs?limit=1&state=finished&outcome=needs_review-2');
  for (const outcome of ['', 'a.b', 'needs review', 'é', 'o'.repeat(65)]) {
    await assert.rejects(
      async () => client.list('secret', 20, { outcome }),
      (error) => error.kind === 'invalid-request',
    );
  }
  assert.equal(requests.length, 1);
});

test('list searches one case by a header and refuses another form before I/O', async (context) => {
  const FOUND = { ...STATUS, caseReference: { label: 'Application number', value: 'AP/2026-17#a' } };
  const { baseUrl, requests } = await serve(context, scripted([
    { status: 200, document: { runs: [FOUND] } }, { status: 200, document: { runs: [STATUS] } },
  ]));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });

  const search = { caseReference: 'AP/2026-17#a' };
  assert.deepEqual(await client.list('token', 5, search), { kind: 'complete', value: { runs: [FOUND] } });
  assert.equal(requests[0].path, '/v1/runs?limit=5');
  assert.equal(requests[0].headers['registry-case-reference'], 'AP/2026-17#a');
  // Without the header the list is not filtered. It is never shown as found.
  await assert.rejects(async () => client.list('token', 5, search), (error) =>
    error.kind === 'protocol' && error.protocolFailure === 'case-reference-unanswered'
      && error.message.includes('does not show the reference') && !error.message.includes('AP/2026'));
  for (const caseReference of ['', 'AP 17', 'é', '9'.repeat(65)]) {
    await assert.rejects(
      async () => client.list('token', 5, { caseReference }),
      (error) => error.kind === 'invalid-request',
    );
  }
  assert.equal(requests.length, 2);
});

test('list combines office with outcome and refuses invalid office names before I/O', async (context) => {
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document: { runs: [] } }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });

  await client.list('token', 5, { outcome: 'review-expired', office: 'permits' });
  assert.equal(requests[0].path, '/v1/runs?limit=5&outcome=review-expired&office=permits');
  for (const office of ['', 'permits office', 'o'.repeat(65)]) {
    await assert.rejects(
      async () => client.list('token', 5, { office }),
      (error) => error.kind === 'invalid-request',
    );
  }
  assert.equal(requests.length, 1);
});

test('list forwards the place, doubt and time filters and the order', async (context) => {
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document: { runs: [] } }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });
  const workflowRevision = `sha256:${'0a'.repeat(32)}`;
  await client.list('token', 5, {
    workflow: 'permit', workflowRevision, step: 'await-review', failureCode: 'none', uncertain: false,
    current: true, waiting: true, openWork: true, order: 'deadline',
    deadlineBefore: '2026-10-10T14:00:00+02:00', waitEndsBefore: '2026-10-11T12:00:00Z',
    ranOut: 'wait', ranOutStep: 'await-payment', ranOutAfter: '2026-10-01T14:00:00+02:00', ranOutBefore: '2026-10-08T12:00:00Z',
  });
  assert.deepEqual(Object.fromEntries(new URL(requests[0].path, baseUrl).searchParams), {
    limit: '5', workflow: 'permit', workflowRevision, step: 'await-review', failureCode: 'none', uncertain: 'false',
    current: 'true', waiting: 'true', openWork: 'true', order: 'deadline',
    deadlineBefore: '2026-10-10T12:00:00Z', waitEndsBefore: '2026-10-11T12:00:00Z',
    ranOut: 'wait', ranOutStep: 'await-payment', ranOutAfter: '2026-10-01T12:00:00Z', ranOutBefore: '2026-10-08T12:00:00Z',
  });
  await client.list('token', 5, { current: false, waiting: null, openWork: false });
  assert.equal(requests[1].path, '/v1/runs?limit=5');
  for (const filters of [
    { step: 'await-review' }, { workflowRevision }, { workflow: 'permit', workflowRevision: 'sha256:00' },
    { failureCode: '' }, { deadlineBefore: 'tomorrow' }, { order: 'newest' }, { uncertain: 'false' },
    { ranOut: 'wait' }, { ranOut: 'both', ranOutAfter: '2026-10-01T12:00:00Z', ranOutBefore: '2026-10-08T12:00:00Z' },
    { ranOut: 'case', ranOutAfter: '2026-10-01T12:00:00Z', ranOutBefore: '2026-11-08T12:00:00Z' },
  ]) {
    await assert.rejects(async () => client.list('token', 5, filters), error => error.kind === 'invalid-request');
  }
  assert.equal(requests.length, 2);
});

const COUNTS = {
  observedAt: '2026-10-10T12:00:00Z',
  scope: { workflows: ['permit'] },
  truncated: false,
  deadlineBefore: '2026-10-11T12:00:00Z',
  waitEndsBefore: '2026-10-12T12:00:00Z',
  groups: [{
    workflow: 'permit', workflowLabel: 'Permit application', workflowRevision: `sha256:${'0a'.repeat(32)}`,
    step: 'await-review', stepLabel: null, state: 'running', failureCode: null, uncertain: false,
    connection: 'casework', count: 3,
    earliestAdmittedAt: '2026-10-01T12:00:00Z', latestAdmittedAt: '2026-10-09T12:00:00Z',
    earliestStoppedAt: null, latestStoppedAt: null, nearestDeadlineAt: '2026-10-11T09:00:00Z', deadlineSoon: 1,
    waiting: { count: 3, oldestStartedAt: '2026-10-01T12:01:00Z', endingSoon: 2 },
  }],
  officeWork: [{
    workflow: 'permit', office: 'permits', officeLabel: 'Permit office', count: 2, oldestRecordedAt: '2026-10-02T12:00:00Z',
  }],
  runsWithUnconfirmedReminder: 1,
  ranOut: {
    from: '2026-10-03T12:00:00Z', to: '2026-10-10T12:00:00Z',
    steps: [{
      workflow: 'permit', workflowLabel: 'Permit application', workflowRevision: `sha256:${'0a'.repeat(32)}`,
      step: 'await-review', stepLabel: null, byCaseLimit: 0, byWaitLimit: 4,
    }],
  },
};

test('counts reads one snapshot and forwards its query', async (context) => {
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document: COUNTS }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });

  assert.deepEqual(await client.counts('token'), { kind: 'complete', value: COUNTS });
  await client.counts('token', {
    workflow: 'permit', deadlineBefore: '2026-10-11T14:00:00+02:00', waitEndsBefore: undefined,
    ranOutAfter: '2026-10-01T12:00:00Z', ranOutBefore: '2026-10-08T12:00:00Z',
  });
  assert.equal(requests[0].path, '/v1/run-counts');
  assert.deepEqual(Object.fromEntries(new URL(requests[1].path, baseUrl).searchParams), {
    workflow: 'permit', deadlineBefore: '2026-10-11T12:00:00Z',
    ranOutAfter: '2026-10-01T12:00:00Z', ranOutBefore: '2026-10-08T12:00:00Z',
  });
  for (const query of [{ workflow: 'a.b' }, { step: 'await-review' }, [], 'permit', { deadlineBefore: 'tomorrow' }, { ranOutAfter: '2026-10-01T12:00:00Z' }]) {
    await assert.rejects(async () => client.counts('token', query), error => error.kind === 'invalid-request');
  }
  await assert.rejects(async () => client.counts('token', null, 'permit'), error => error.kind === 'invalid-request');
  assert.equal(requests.length, 2);
});

test('history reads one page of its run', async (context) => {
  const entry = {
    recordedAt: '2026-10-10T12:00:00Z', kind: 'a-later-kind', step: 'await-review', stepLabel: null,
    visit: 2, attempts: 3, result: 'correct', resultLabel: 'Correct the application', cause: null, reasonCode: 'dependency-recovered', operatorReference: 'INC-1',
  };
  const page = {
    runId: RUN_ID, workflow: 'permit', workflowRevision: `sha256:${'0a'.repeat(32)}`, complete: true, items: [entry], nextCursor: 'next',
  };
  let document = page;
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });

  assert.deepEqual(await client.history('token', RUN_ID, 1, 'opaque'), { kind: 'complete', value: page });
  assert.equal(requests[0].path, `/v1/runs/${RUN_ID}/history?limit=1&cursor=opaque`);
  document = { ...page, runId: '00000000-0000-4000-8000-000000000001' };
  await assert.rejects(async () => client.history('token', RUN_ID, 1), error => error.kind === 'protocol');
  for (const [limit, cursor] of [[0], [101], [1.5], [1, '']]) {
    await assert.rejects(async () => client.history('token', RUN_ID, limit, cursor), error => error.kind === 'invalid-request');
  }
  assert.equal(requests.length, 2);
});

test('list rejects a misspelled or misplaced filter before it could return a broader page', async (context) => {
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document: { runs: [] } }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });
  let accessed = false;
  for (const filters of [{ officeName: 'permits' }, [], 'cursor-before', { get office() { accessed = true; return 'permits'; } }]) {
    await assert.rejects(async () => client.list('token', 5, filters), error => error.kind === 'invalid-request');
  }
  await assert.rejects(async () => client.list('token', 5, null, 'finished'), error => error.kind === 'invalid-request');
  assert.equal(accessed, false);
  assert.equal(requests.length, 0);
});

test('list accepts an unset first-page cursor while checking every filter name', async (context) => {
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document: { runs: [] } }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });
  let cursor;
  await client.list('token', 20, { office: 'permits', cursor });
  assert.equal(requests[0].path, '/v1/runs?limit=20&office=permits');
  await assert.rejects(async () => client.list('token', 20, { officeName: undefined }),
    error => error.kind === 'invalid-request');
  assert.equal(requests.length, 1);
});

test('list filters unknown reminders without changing run state or following another page', async (context) => {
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document: { runs: [] } }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });
  const list = (value, office = null) => client.list('token', 5, { cursor: 'cursor-before', office, unknownReminders: value });
  await list(true);
  await list(true, 'permits');
  await list(false);
  await list(null);
  assert.deepEqual(requests.map(request => request.path), [
    '/v1/runs?limit=5&cursor=cursor-before&reminder=unknown',
    '/v1/runs?limit=5&cursor=cursor-before&office=permits&reminder=unknown',
    '/v1/runs?limit=5&cursor=cursor-before',
    '/v1/runs?limit=5&cursor=cursor-before',
  ]);
  for (const value of ['true', 1, {}]) {
    await assert.rejects(async () => list(value), error => error.kind === 'invalid-request');
  }
  assert.equal(requests.length, 4);
});

test('list filters reminders that were not sent, and never two kinds at once', async (context) => {
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document: { runs: [] } }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });
  await client.list('token', 5, { rejectedReminders: true });
  await client.list('token', 5, { retryReminders: true });
  assert.deepEqual(requests.map(request => request.path), [
    '/v1/runs?limit=5&reminder=rejected',
    '/v1/runs?limit=5&reminder=retry',
  ]);
  for (const filters of [
    { rejectedReminders: 'true' },
    { retryReminders: 'true' },
    { rejectedReminders: true, unknownReminders: true },
    { rejectedReminders: true, retryReminders: true },
  ]) {
    await assert.rejects(async () => client.list('token', 5, filters), error => error.kind === 'invalid-request');
  }
  assert.equal(requests.length, 2);
});

test('an invalid retry or cancellation reason fails before I/O', async (context) => {
  const { baseUrl, requests } = await serve(context, () => ({ status: 500, document: {} }));
  const { CoordinatorClient, CoordinatorClientError } = require('../client');
  const client = new CoordinatorClient({ baseUrl });

  for (const reason of [
    '',
    'response-lost',
    {},
    { reasonCode: 'not-a-code' },
    { reasonCode: 'other' },
    { reasonCode: 'response-lost', operatorReference: '' },
    { reasonCode: 'response-lost', operatorReference: '-INC-1' },
    { reasonCode: 'response-lost', operatorReference: 'line\nbreak' },
    { reasonCode: 'response-lost', operatorReference: 'r'.repeat(65) },
    { reasonCode: 'response-lost', extra: 'x' },
  ]) {
    for (const method of ['reconcile', 'retrySame', 'cancel']) {
      await assert.rejects(async () => client[method]('secret', RUN_ID, reason), (error) => {
        assert.ok(error instanceof CoordinatorClientError, method);
        assert.equal(error.kind, 'invalid-request', method);
        return true;
      });
    }
  }
  assert.equal(requests.length, 0);
});

test('a refused list, retry, or cancellation keeps its status and code', async (context) => {
  const { baseUrl, requests } = await serve(context, (request) => {
    if (request.method === 'GET') return problem(400, 'request.invalid', { detail: 'canary' });
    if (request.url.endsWith('/retry-same')) return problem(409, 'retry.refused', { detail: 'canary' });
    return problem(409, 'execution.held', { title: 'canary' });
  });
  const { CoordinatorClient, CoordinatorClientError } = require('../client');
  const client = new CoordinatorClient({ baseUrl });

  for (const [call, status, code] of [
    [() => client.list('secret', 20), 400, 'request.invalid'],
    [() => client.retrySame('secret', RUN_ID, REASON_RECOVERED), 409, 'retry.refused'],
    [() => client.cancel('secret', RUN_ID, REASON_WITHDRAWN), 409, 'execution.held'],
  ]) {
    await assert.rejects(call(), (error) => {
      assert.ok(error instanceof CoordinatorClientError);
      assert.equal(error.kind, 'problem');
      assert.equal(error.status, status);
      assert.equal(error.code, code);
      assert.equal(error.outcomeUnknown, false);
      assert.doesNotMatch(inspectValue(error), /canary|secret/);
      return true;
    });
  }
  assert.equal(requests.length, 3);
});

test('retrySame and cancel are sent once even when their outcome is unknown', async (context) => {
  const { baseUrl, requests } = await serve(context, scripted([UNAVAILABLE, { status: 200, document: RETRY_SCHEDULED }]));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl, maximumMutationRetries: 2 });

  await assert.rejects(client.retrySame('secret', RUN_ID, REASON_RECOVERED), (error) => {
    assert.equal(error.kind, 'problem');
    assert.equal(error.status, 503);
    assert.equal(error.outcomeUnknown, true);
    return true;
  });
  assert.equal(requests.length, 1);
});

test('a retry answer for another run is a protocol failure', async (context) => {
  const { baseUrl } = await serve(context, () => ({
    status: 200,
    document: { runId: '1f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d', status: 'retry-scheduled' },
  }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });

  await assert.rejects(client.retrySame('secret', RUN_ID, REASON_RECOVERED), (error) => {
    assert.equal(error.kind, 'protocol');
    assert.equal(error.protocolFailure, 'body');
    assert.equal(error.outcomeUnknown, true);
    return true;
  });
});

test('invalid request documents and run identifiers fail before I/O', async (context) => {
  const { baseUrl, requests } = await serve(context, () => ({ status: 500, document: {} }));
  const { CoordinatorClient, CoordinatorClientError } = require('../client');
  const client = new CoordinatorClient({ baseUrl });

  assert.throws(
    () => client.start('secret', 'admission-42', { workflow: 'decision-follow-up', "workflowRevision": "sha256:0000000000000000000000000000000000000000000000000000000000000000", input: { unsafe: 9_007_199_254_740_992 } }),
    (error) => error instanceof CoordinatorClientError && error.kind === 'invalid-request',
  );
  await assert.rejects(
    client.status('secret', 'not-a-run-id'),
    (error) => error instanceof CoordinatorClientError && error.kind === 'invalid-request',
  );
  assert.equal(requests.length, 0);
});

test('a service problem on a read is safe and is never resent', async (context) => {
  const problemMessage = 'internal operator detail secret-should-not-escape';
  const { baseUrl, requests } = await serve(context, () => problem(503, 'service.unavailable', {
    title: 'private runbook',
    detail: problemMessage,
  }));
  const { CoordinatorClient, CoordinatorClientError } = require('../client');
  const client = new CoordinatorClient({ baseUrl });

  await assert.rejects(
    client.reconcile('reconcile-secret', RUN_ID, REASON_LOST),
    (error) => {
      assert.ok(error instanceof CoordinatorClientError);
      assert.equal(error.kind, 'problem');
      assert.equal(error.code, 'service.unavailable');
      assert.equal(error.status, 503);
      assert.equal(error.outcomeUnknown, true);
      const displayed = inspectValue(error);
      assert.doesNotMatch(displayed, /secret-should-not-escape|private runbook|reconcile-secret/);
      return true;
    },
  );
  assert.equal(requests.length, 1);
});

test('an unknown admission outcome is resent under the same key and body', async (context) => {
  const { baseUrl, requests } = await serve(context, scripted([UNAVAILABLE, { status: 200, document: STATUS }]));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });
  const request = { workflow: 'decision-follow-up', "workflowRevision": "sha256:0000000000000000000000000000000000000000000000000000000000000000", input: { record: 'case-42' } };

  assert.deepEqual(await client.start('one-call-secret', 'admission-42', request), { kind: 'complete', value: STATUS });
  assert.equal(requests.length, 2);
  for (const sent of requests) {
    assert.equal(sent.method, 'POST');
    assert.equal(sent.path, '/v1/runs');
    assert.equal(sent.headers['idempotency-key'], 'admission-42');
    assert.equal(sent.body, requests[0].body);
  }
});

test('a retry ceiling of zero sends an admission once and reports the outcome unknown', async (context) => {
  const { baseUrl, requests } = await serve(context, scripted([UNAVAILABLE, { status: 200, document: STATUS }]));
  const { CoordinatorClient, CoordinatorClientError } = require('../client');
  const client = new CoordinatorClient({ baseUrl, maximumMutationRetries: 0 });

  await assert.rejects(client.start('one-call-secret', 'key-1', { workflow: 'decision-follow-up', "workflowRevision": "sha256:0000000000000000000000000000000000000000000000000000000000000000", input: {} }), (error) => {
    assert.ok(error instanceof CoordinatorClientError);
    assert.equal(error.kind, 'problem');
    assert.equal(error.status, 503);
    assert.equal(error.code, 'service.unavailable');
    assert.equal(error.outcomeUnknown, true);
    return true;
  });
  assert.equal(requests.length, 1);
});

test('a 4xx refusal of an admission is never resent and reports the outcome known', async (context) => {
  const { baseUrl, requests } = await serve(context, scripted([CONFLICT, { status: 200, document: STATUS }]));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl, maximumMutationRetries: 2 });

  await assert.rejects(client.start('one-call-secret', 'key-1', { workflow: 'decision-follow-up', "workflowRevision": "sha256:0000000000000000000000000000000000000000000000000000000000000000", input: {} }), (error) => {
    assert.equal(error.kind, 'problem');
    assert.equal(error.status, 409);
    assert.equal(error.code, 'idempotency.key-reused');
    assert.equal(error.outcomeUnknown, false);
    return true;
  });
  assert.equal(requests.length, 1);
});

test('a workflow the deployment does not serve is refused once with a known outcome', async (context) => {
  const { baseUrl, requests } = await serve(context, scripted([
    problem(404, 'workflow.not-served', { title: 'private runbook', detail: 'canary' }),
    { status: 200, document: STATUS },
  ]));
  const { CoordinatorClient, CoordinatorClientError } = require('../client');
  const client = new CoordinatorClient({ baseUrl, maximumMutationRetries: 2 });

  await assert.rejects(client.start('one-call-secret', 'key-1', { workflow: 'decision-follow-up', "workflowRevision": "sha256:0000000000000000000000000000000000000000000000000000000000000000", input: {} }), (error) => {
    assert.ok(error instanceof CoordinatorClientError);
    assert.equal(error.kind, 'problem');
    assert.equal(error.status, 404);
    assert.equal(error.code, 'workflow.not-served');
    assert.equal(error.outcomeUnknown, false);
    assert.doesNotMatch(inspectValue(error), /canary|private runbook|one-call-secret/);
    return true;
  });
  assert.equal(requests.length, 1);
});

test('a run of a workflow outside the caller policy reads as absent on every run action', async (context) => {
  const { baseUrl, requests } = await serve(context, () => problem(404, 'run.not-visible'));
  const { CoordinatorClient, CoordinatorClientError } = require('../client');
  const client = new CoordinatorClient({ baseUrl, maximumMutationRetries: 2 });

  for (const call of [
    () => client.status('secret', RUN_ID),
    () => client.inspect('secret', RUN_ID),
    () => client.reconcile('secret', RUN_ID, REASON_LOST),
    () => client.retrySame('secret', RUN_ID, REASON_RECOVERED),
    () => client.cancel('secret', RUN_ID, REASON_WITHDRAWN),
  ]) {
    await assert.rejects(call(), (error) => {
      assert.ok(error instanceof CoordinatorClientError);
      assert.equal(error.kind, 'problem');
      assert.equal(error.status, 404);
      assert.equal(error.code, 'run.not-visible');
      assert.equal(error.outcomeUnknown, false);
      return true;
    });
  }
  assert.equal(requests.length, 5);
});

test('a refusal that is not the exact problem document is a protocol failure', async (context) => {
  const wrongTrace = problem(404, 'run.not-visible');
  wrongTrace.document = { ...wrongTrace.document, traceId: '0af7651916cd43dd8448eb211c80319c' };
  const answers = [
    [{ ...problem(404, 'run.not-visible'), contentType: 'application/json' }, 'media-type'],
    [{ status: 404, document: { code: 'run.not-visible', message: 'canary', suggestedAction: null } }, 'problem'],
    [wrongTrace, 'problem'],
  ];
  const { baseUrl, requests } = await serve(context, scripted(answers.map(([answer]) => answer)));
  const { CoordinatorClient, CoordinatorClientError } = require('../client');
  const client = new CoordinatorClient({ baseUrl });

  for (const [, failure] of answers) {
    await assert.rejects(client.status('secret', RUN_ID), (error) => {
      assert.ok(error instanceof CoordinatorClientError);
      assert.equal(error.kind, 'protocol');
      assert.equal(error.protocolFailure, failure);
      assert.equal(error.code, undefined);
      assert.doesNotMatch(inspectValue(error), /canary|secret/);
      return true;
    });
  }
  assert.equal(requests.length, 3);
});

test('a retry ceiling outside zero to two is a configuration error', () => {
  const { CoordinatorClient, CoordinatorClientError } = require('../client');
  for (const maximumMutationRetries of [0, 1, 2]) {
    assert.ok(new CoordinatorClient({ baseUrl: 'https://coordinator.example/', maximumMutationRetries }));
  }
  for (const maximumMutationRetries of [3, 255, 256, -1, 1.5, '1', true, Number.MAX_SAFE_INTEGER + 1]) {
    assert.throws(() => new CoordinatorClient({ baseUrl: 'https://coordinator.example/', maximumMutationRetries }), (error) => {
      assert.ok(error instanceof CoordinatorClientError, `${maximumMutationRetries}`);
      assert.equal(error.kind, 'configuration', `${maximumMutationRetries}`);
      assert.equal(error.outcomeUnknown, false);
      return true;
    });
  }
});

test('a configuration member outside the declared set is a configuration error', () => {
  const { CoordinatorClient, CoordinatorClientError } = require('../client');
  for (const member of ['maxMutationRetries', 'maximumMutationRetry', 'requestTimeoutMilliseconds', 'attemptTimeoutMs', 'maxResponseBytes', 'authorization']) {
    assert.throws(() => new CoordinatorClient({ baseUrl: 'https://coordinator.example/', [member]: 0 }), (error) => {
      assert.ok(error instanceof CoordinatorClientError, member);
      assert.equal(error.kind, 'configuration', member);
      return true;
    });
  }
});

test('null is not an omission for non-nullable JavaScript configuration', () => {
  const { CoordinatorClient, CoordinatorClientError } = require('../client');
  for (const member of [
    'attemptTimeoutMilliseconds',
    'connectTimeoutMilliseconds',
    'maximumResponseBytes',
    'userAgent',
    'trustedRootCertificates',
    'maximumMutationRetries',
  ]) {
    assert.throws(
      () => new CoordinatorClient({ baseUrl: 'https://coordinator.example/', [member]: null }),
      (error) => {
        assert.ok(error instanceof CoordinatorClientError, member);
        assert.equal(error.kind, 'configuration', member);
        assert.equal(error.outcomeUnknown, false, member);
        return true;
      },
    );
  }
});

test('trusted root certificates accept PEM text, not binary data', () => {
  const { CoordinatorClient, CoordinatorClientError } = require('../client');
  assert.throws(
    () => new CoordinatorClient({
      baseUrl: 'https://coordinator.example/',
      trustedRootCertificates: Buffer.from('not PEM text'),
    }),
    (error) => {
      assert.ok(error instanceof CoordinatorClientError);
      assert.equal(error.kind, 'configuration');
      assert.equal(error.outcomeUnknown, false);
      return true;
    },
  );
});

test('workflow discovery is a bounded read under the exact client contract', async (context) => {
  const contract = { workflow: 'decision-follow-up', workflowRevision: STATUS.workflowRevision, input: { type: 'object' }, outcomes: { accepted: { type: 'object' } } };
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document: contract }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });
  assert.deepEqual(await client.workflow('token', 'decision-follow-up'), { kind: 'complete', value: contract });
  assert.equal(requests.length, 1);
  assert.equal(requests[0].method, 'GET');
  assert.equal(requests[0].path, '/v1/workflows/decision-follow-up');
  assert.equal(requests[0].headers['idempotency-key'], undefined);
});

test('workflow discovery never surfaces a review policy member', async (context) => {
  const contract = { workflow: 'decision-follow-up', workflowRevision: STATUS.workflowRevision, input: { type: 'object' }, outcomes: { accepted: { type: 'object' } } };
  const { baseUrl, requests } = await serve(context, () => ({ status: 200, document: { ...contract, reviewPolicy: null } }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });
  assert.deepEqual(await client.workflow('token', 'decision-follow-up'), { kind: 'complete', value: contract });
  assert.equal(requests.length, 1);
});

test('responses ignore members the client does not recognise and keep none of them', async (context) => {
  const canary = 'unrecognised-canary';
  const { baseUrl } = await serve(context, (request) => ({
    status: 200,
    document: request.url.endsWith('/inspect')
      ? { ...INSPECTION, addedLater: canary, run: { ...STATUS, addedLater: canary } }
      : request.url.includes('?limit=')
        ? { runs: [{ ...STATUS, addedLater: canary }], addedLater: canary }
        : { ...STATUS, addedLater: canary },
  }));
  const { CoordinatorClient } = require('../client');
  const client = new CoordinatorClient({ baseUrl });
  const answers = [
    [await client.status('token', RUN_ID), STATUS],
    [await client.inspect('token', RUN_ID), INSPECTION],
    [await client.list('token', 5), { runs: [STATUS] }],
  ];
  for (const [answer, expected] of answers) {
    assert.deepEqual(answer, { kind: 'complete', value: expected });
    assert.ok(!JSON.stringify(answer).includes(canary));
  }
});


test('list refuses received runs outside the intersected state and attention filters', async (context) => {
  let state = 'running';
  let empty = false;
  const { baseUrl, requests } = await serve(context, () => ({
    status: 200, document: {runs: empty ? [] : [{...STATUS, state, outcome: state === 'finished' ? 'completed' : null}]},
  }));
  const {CoordinatorClient, CoordinatorClientError} = require('../client');
  const client = new CoordinatorClient({baseUrl});
  for (const [filter, attention, returned] of [
    [null, true, 'attention'], [null, true, 'failed'], [null, false, 'running'],
    ['failed', true, 'failed'], ['attention', true, 'attention'], ['running', false, 'running'],
  ]) {
    state = returned;
    const result = await client.list('filter-token-canary', 1, { state: filter, attention });
    assert.deepEqual(result, {kind: 'complete', value: {runs: [{...STATUS, state}]}});
  }
  for (const [filter, attention, returned] of [
    ['failed', null, 'finished'], [null, true, 'running'], [null, false, 'attention'],
    [null, false, 'failed'], ['attention', true, 'failed'], ['attention', false, 'attention'],
  ]) {
    state = returned;
    const count = requests.length;
    await assert.rejects(client.list('filter-token-canary', 1, { state: filter, attention }), error => {
      assert.ok(error instanceof CoordinatorClientError);
      assert.equal(error.kind, 'protocol');
      assert.equal(error.protocolFailure, 'body');
      assert.doesNotMatch(inspectValue(error), /filter-token-canary/);
      return true;
    });
    assert.equal(requests.length, count + 1, 'validate one received page without following or retrying');
  }
  empty = true;
  assert.deepEqual(await client.list('token', 1, { state: 'attention', attention: false }), {kind: 'complete', value: {runs: []}});
});

test('strict development-peer policy is an explicit boolean option', () => {
  const { CoordinatorClient } = require('../client');
  const baseUrl = 'https://coordinator.example.invalid/';
  for (const refuseDevelopmentPeer of [false, true]) {
    assert.ok(new CoordinatorClient({ baseUrl, refuseDevelopmentPeer }));
  }
  assert.throws(
    () => new CoordinatorClient({ baseUrl, refuseDevelopmentPeer: 'true' }),
    (error) => error.kind === 'configuration',
  );
});

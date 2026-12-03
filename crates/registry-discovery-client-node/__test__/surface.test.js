'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const test = require('node:test');
const { inspect } = require('node:util');
const {
  AcceptedServiceSelection,
  DiscoveryClient,
  DiscoveryClientError,
  acceptSelection,
  renewUnchangedSelection,
  selectEvidenceAlternative,
  selectEvidenceService,
  validateSelectionStructure,
} = require('../client');

test('structural validation exports only the canonical name', () => {
  assert.equal(Object.hasOwn(require('../client'), 'validateSelection'), false);
  assert.equal(Object.hasOwn(require('../index'), 'validateSelection'), false);
  assert.equal(typeof validateSelectionStructure, 'function');
});

function withDerivedBindingId(value) {
  const identity = {
    conformsTo: value.conformsTo,
    endpointUrl: value.endpointUrl,
    evidenceTypeIds: value.evidenceTypeIds,
    operationFamilyIds: value.operationFamilyIds,
    semanticClassIds: value.semanticClassIds,
    serviceId: value.serviceId,
    serviceKind: value.serviceKind,
  };
  const digest = crypto.createHash('sha256').update(JSON.stringify(identity)).digest('hex');
  return {
    ...value,
    bindingId: `urn:registrystack:discovery:binding:sha256:${digest}`,
  };
}

function withoutEvidenceContext(value) {
  const { evidenceResolution: _resolution, mappingRevision: _mapping, ...remaining } = value;
  return remaining;
}

const digest = `sha256:${'1'.repeat(64)}`;
const service = withDerivedBindingId({
  recordId: 'record-a',
  serviceId: 'urn:example:service:a',
  serviceKind: 'evidence',
  title: 'Evidence service',
  description: 'Issues minimum-disclosure evidence',
  endpointUrl: 'https://provider.example/evidence',
  publisherId: 'urn:example:publisher',
  legalIssuerId: 'urn:example:issuer',
  technicalProviderId: 'urn:example:provider',
  jurisdictions: ['urn:example:jurisdiction'],
  conformsTo: ['urn:example:profile'],
  evidenceTypeIds: ['urn:example:evidence-type'],
  semanticClassIds: [],
  operationFamilyIds: [],
  originId: 'origin-a',
  originUrl: 'https://provider.example/catalog.jsonld',
  originContentDigest: digest,
  originFetchedAt: '2026-08-15T00:00:00Z',
});
const expectedEvidence = Object.freeze({
  serviceKind: 'evidence',
  serviceId: 'urn:example:service:a',
  endpointUrl: 'https://provider.example/evidence',
  legalIssuerId: 'urn:example:issuer',
  technicalProviderId: 'urn:example:provider',
  jurisdictions: ['urn:example:jurisdiction'],
  conformsTo: ['urn:example:profile'],
  evidenceTypeIds: ['urn:example:evidence-type'],
  matchedCapability: { kind: 'evidence-type', id: 'urn:example:evidence-type' },
  evidenceResolution: {
    requirementId: 'urn:example:requirement',
    mappingRevision: digest,
    evidenceTypeListId: 'urn:example:list',
    evidenceTypeIds: ['urn:example:evidence-type'],
    mappingId: 'urn:example:mapping',
    mappingAuthorityId: 'urn:example:mapping-authority',
  },
});

function evidenceTrustProjection(candidate) {
  return {
    serviceKind: candidate.serviceKind,
    serviceId: candidate.serviceId,
    endpointUrl: candidate.endpointUrl,
    legalIssuerId: candidate.legalIssuerId,
    technicalProviderId: candidate.technicalProviderId,
    jurisdictions: candidate.jurisdictions,
    conformsTo: candidate.conformsTo,
    evidenceTypeIds: candidate.evidenceTypeIds,
    matchedCapability: candidate.matchedCapability,
    evidenceResolution: candidate.evidenceResolution,
  };
}

function acceptsExpectedEvidence(candidate) {
  const resolution = candidate.evidenceResolution;
  const expectedResolution = expectedEvidence.evidenceResolution;
  return resolution !== undefined
    && candidate.serviceKind === expectedEvidence.serviceKind
    && candidate.serviceId === expectedEvidence.serviceId
    && candidate.endpointUrl === expectedEvidence.endpointUrl
    && candidate.legalIssuerId === expectedEvidence.legalIssuerId
    && candidate.technicalProviderId === expectedEvidence.technicalProviderId
    && candidate.jurisdictions.length === expectedEvidence.jurisdictions.length
    && candidate.jurisdictions.every((value, index) => (
      value === expectedEvidence.jurisdictions[index]
    ))
    && candidate.conformsTo.length === expectedEvidence.conformsTo.length
    && candidate.conformsTo.every((value, index) => value === expectedEvidence.conformsTo[index])
    && candidate.evidenceTypeIds.length === expectedEvidence.evidenceTypeIds.length
    && candidate.evidenceTypeIds.every((value, index) => (
      value === expectedEvidence.evidenceTypeIds[index]
    ))
    && candidate.matchedCapability.kind === expectedEvidence.matchedCapability.kind
    && candidate.matchedCapability.id === expectedEvidence.matchedCapability.id
    && resolution.requirementId === expectedResolution.requirementId
    && resolution.mappingRevision === expectedResolution.mappingRevision
    && resolution.evidenceTypeListId === expectedResolution.evidenceTypeListId
    && resolution.evidenceTypeIds.length === expectedResolution.evidenceTypeIds.length
    && resolution.evidenceTypeIds.every((value, index) => (
      value === expectedResolution.evidenceTypeIds[index]
    ))
    && resolution.mappingId === expectedResolution.mappingId
    && resolution.mappingAuthorityId === expectedResolution.mappingAuthorityId;
}

test('search, resolve, and inert exact selection accept a development peer unless explicitly refused', async (t) => {
  const server = http.createServer((request, response) => {
    response.setHeader('registry-posture', 'development');
    response.setHeader('content-type', 'application/json');
    if (request.method === 'GET' && request.url.startsWith('/v1/services')) {
      response.end(JSON.stringify({
        catalogRevision: digest,
        items: [{ ...service, futureServiceMetadata: { label: 'ignored' } }],
        futureSearchMetadata: { label: 'ignored' },
      }));
      return;
    }
    if (request.method === 'POST' && request.url === '/v1/evidence-types/resolve') {
      response.end(JSON.stringify({
        requirementId: 'urn:example:requirement',
        mappingRevision: digest,
        alternatives: [{
          evidenceTypeListId: 'urn:example:list',
          evidenceTypeIds: ['urn:example:evidence-type'],
          mappingId: 'urn:example:mapping',
          mappingAuthorityId: 'urn:example:mapping-authority',
          futureAlternativeMetadata: { label: 'ignored' },
        }],
        futureResolutionMetadata: { label: 'ignored' },
      }));
      return;
    }
    response.statusCode = 404;
    response.end();
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const baseUrl = `http://127.0.0.1:${server.address().port}/`;
  for (const [options, refuse] of [
    [baseUrl, false], [{ baseUrl }, false],
    [{ baseUrl, refuseDevelopmentPeer: false }, false],
    [{ baseUrl, refuseDevelopmentPeer: true }, true],
  ]) {
    const client = new DiscoveryClient(options);
    const response = client.searchEvidenceServices({ evidenceTypeId: 'urn:example:evidence-type' });
    if (refuse) {
      await assert.rejects(response, (error) => error.kind === 'development-peer');
    } else {
      assert.equal((await response).items.length, 1);
    }
  }
  assert.throws(
    () => new DiscoveryClient({ baseUrl, allowDevelopmentPeer: true }),
    (error) => error.kind === 'configuration',
  );
  const client = new DiscoveryClient(baseUrl);

  const found = await client.searchEvidenceServices({
    evidenceTypeId: 'urn:example:evidence-type',
  });
  const resolved = await client.resolveEvidenceTypes({
    requirementId: 'urn:example:requirement',
  });
  const resolution = selectEvidenceAlternative(resolved);
  const selection = client.selectEvidenceService(found, {
    recordId: 'record-a',
    evidenceTypeId: 'urn:example:evidence-type',
    resolution,
  });
  assert.equal(selection.endpointUrl, service.endpointUrl);
  assert.equal(selection.originContentDigest, digest);
  assert.equal(selection.evidenceResolution.requirementId, 'urn:example:requirement');
  assert.equal(Object.hasOwn(found, 'futureSearchMetadata'), false);
  assert.equal(Object.hasOwn(found.items[0], 'futureServiceMetadata'), false);
  assert.equal(Object.hasOwn(resolved, 'futureResolutionMetadata'), false);
  assert.equal(Object.hasOwn(resolved.alternatives[0], 'futureAlternativeMetadata'), false);
  assert.deepEqual(
    selectEvidenceService(found, {
      recordId: 'record-a',
      evidenceTypeId: 'urn:example:evidence-type',
      resolution,
    }).matchedCapability,
    { kind: 'evidence-type', id: 'urn:example:evidence-type' },
  );
  assert.equal(validateSelectionStructure(selection).recordId, 'record-a');

  assert.equal(JSON.parse(JSON.stringify(selection)).recordId, 'record-a');
});

test('a Discovery problem names its kind in kebab-case and its code', async () => {
  const problems = [
    ['not-found', 404, 'Not found', 'request.not-found'],
    ['invalid-request', 400, 'Invalid request', 'request.invalid'],
    ['result-bound-exceeded', 422, 'Result bound exceeded', 'request.result-bound-exceeded'],
  ];
  for (const [name, status, title, code] of problems) {
    const server = http.createServer((_request, response) => {
      response.statusCode = status;
      response.setHeader('content-type', 'application/problem+json');
      response.end(JSON.stringify({
        type: `https://id.registrystack.org/problems/registry-discovery/${name}`,
        title,
        status,
      }));
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const client = new DiscoveryClient(`http://127.0.0.1:${server.address().port}/`);
    await assert.rejects(
      client.searchEvidenceServices({ evidenceTypeId: 'urn:example:evidence-type' }),
      (error) => error instanceof DiscoveryClientError
        && error.kind === 'problem'
        && error.status === status
        && error.problem === name
        && error.code === code
        && error.problemType === undefined,
    );
    await new Promise((resolve) => server.close(resolve));
  }
});

test('shared raw HTTP responses preserve the reader contract', async (t) => {
  const fixtures = require('../../registry-discovery-client/tests/fixtures/http-responses.json');
  for (const fixture of fixtures) {
    await t.test(fixture.name, async (t) => {
      const server = http.createServer((_request, response) => {
        response.statusCode = fixture.status;
        response.setHeader('content-type', fixture.mediaType);
        if (fixture.traceparents?.length) response.setHeader('traceparent', fixture.traceparents);
        response.end(fixture.body);
      });
      await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
      t.after(() => new Promise((resolve) => server.close(resolve)));
      const client = new DiscoveryClient(`http://127.0.0.1:${server.address().port}/`);
      const result = fixture.resolve
        ? client.resolveEvidenceTypes({ requirementId: 'urn:example:requirement' })
        : client.searchEvidenceServices({ evidenceTypeId: 'urn:example:evidence-type' });
      if (fixture.kind === 'success') {
        const found = await result;
        assert.equal(found.items[0].recordId, 'record-a');
        assert.equal(Object.hasOwn(found, 'futureSearchMetadata'), false);
        assert.equal(Object.hasOwn(found.items[0], 'futureServiceMetadata'), false);
      } else {
        await assert.rejects(result, (error) => {
          assert.ok(error instanceof DiscoveryClientError);
          assert.equal(error.kind, fixture.kind);
          if (fixture.kind === 'problem') {
            assert.equal(error.status, fixture.status);
            assert.equal(error.problem, fixture.problem);
            assert.equal(error.problemType, fixture.problemType);
            assert.equal(error.code, fixture.code);
            assert.equal(error.traceId, fixture.traceId);
            assert.doesNotMatch(error.message, /service-(text|detail)-canary/u);
            assert.doesNotMatch(JSON.stringify(error), /futureRecovery/u);
            if (fixture.problemType) {
              for (const rendered of [String(error), error.stack, inspect(error), JSON.stringify(error)]) {
                assert.equal(rendered.includes(fixture.problemType), false);
                assert.equal(rendered.includes(fixture.code), false);
              }
            }
          }
          return true;
        });
      }
    });
  }
});

test('persisted selection rejects positional and extended capability objects before acceptance', () => {
  const valid = require('../../../products/discovery/fixtures/compatibility/pre-retirement-evidence-selection.json');
  const positional = [
    valid.recordId, valid.bindingId, valid.serviceId, valid.serviceKind, valid.endpointUrl,
    valid.publisherId, null, null, null, null, valid.jurisdictions, valid.conformsTo,
    valid.evidenceTypeIds, valid.semanticClassIds, valid.operationFamilyIds,
    valid.matchedCapability, null, valid.originId, valid.originUrl, valid.originContentDigest,
    valid.originFetchedAt, valid.catalogRevision, null,
  ];
  for (const invalid of [
    positional,
    { ...valid, matchedCapability: { ...valid.matchedCapability, unexpected: true } },
    { ...valid, matchedCapability: ['evidence-type', valid.matchedCapability.id] },
  ]) {
    assert.throws(() => acceptSelection(invalid, () => assert.fail('invoked acceptance')),
      (error) => error.kind === 'query');
  }
  assert.deepEqual(validateSelectionStructure(valid), valid);
});

test('adopter acceptance is explicit and precedes credentials or native traffic', () => {
  const resolution = { ...expectedEvidence.evidenceResolution };
  const selection = selectEvidenceService(
    { catalogRevision: digest, items: [service] },
    {
      recordId: service.recordId,
      evidenceTypeId: 'urn:example:evidence-type',
      resolution,
    },
  );
  assert.deepEqual(evidenceTrustProjection(selection), expectedEvidence);
  let tokenConstructions = 0;
  let nativeCalls = 0;
  const invoke = (candidate) => {
    const accepted = acceptSelection(candidate, acceptsExpectedEvidence);
    tokenConstructions += 1;
    nativeCalls += 1;
    return accepted;
  };

  const mutations = [
    (value) => withDerivedBindingId({ ...value, serviceId: 'urn:example:service:other' }),
    (value) => withDerivedBindingId({
      ...value,
      endpointUrl: 'https://other.example/evidence',
    }),
    (value) => ({ ...value, legalIssuerId: 'urn:example:issuer:other' }),
    (value) => withDerivedBindingId({ ...value, conformsTo: ['urn:example:profile:other'] }),
    (value) => ({ ...value, jurisdictions: ['urn:example:jurisdiction:other'] }),
    (value) => ({
      ...value,
      evidenceResolution: {
        ...value.evidenceResolution,
        mappingAuthorityId: 'urn:example:mapping-authority:other',
      },
    }),
    (value) => withoutEvidenceContext(value),
    (value) => withDerivedBindingId({
      ...value,
      evidenceTypeIds: ['urn:example:evidence-type:other'],
      matchedCapability: { kind: 'evidence-type', id: 'urn:example:evidence-type:other' },
      evidenceResolution: {
        ...value.evidenceResolution,
        evidenceTypeIds: ['urn:example:evidence-type:other'],
      },
    }),
  ];
  for (const mutate of mutations) {
    const changed = mutate(selection);
    validateSelectionStructure(changed);
    assert.throws(
      () => invoke(changed),
      (error) => error instanceof DiscoveryClientError
        && error.kind === 'local-acceptance-refused',
    );
  }
  assert.equal(tokenConstructions, 0);
  assert.equal(nativeCalls, 0);

  const accepted = invoke(selection);
  assert.ok(accepted instanceof AcceptedServiceSelection);
  assert.equal(accepted.endpointUrl, expectedEvidence.endpointUrl);
  assert.equal(accepted.selection.recordId, selection.recordId);
  assert.equal(tokenConstructions, 1);
  assert.equal(nativeCalls, 1);
});

test('renewal refreshes provenance but never silently accepts semantic drift', () => {
  const selection = selectEvidenceService(
    { catalogRevision: digest, items: [service] },
    {
      recordId: service.recordId,
      evidenceTypeId: 'urn:example:evidence-type',
      resolution: expectedEvidence.evidenceResolution,
    },
  );
  const refreshedDigest = `sha256:${'2'.repeat(64)}`;
  const current = {
    ...selection,
    originContentDigest: refreshedDigest,
    originFetchedAt: '2026-08-20T00:00:00Z',
    catalogRevision: refreshedDigest,
  };
  assert.equal(
    renewUnchangedSelection(selection, current).originFetchedAt,
    '2026-08-20T00:00:00Z',
  );

  let tokenConstructions = 0;
  let nativeCalls = 0;
  const continueAfterRenewal = (previous, candidate) => {
    const renewed = renewUnchangedSelection(previous, candidate);
    tokenConstructions += 1;
    nativeCalls += 1;
    return renewed;
  };

  const changes = [
    { ...current, registryAuthorityId: 'urn:example:authority:other' },
    { ...current, jurisdictions: ['urn:example:jurisdiction:other'] },
    withDerivedBindingId({
      ...current,
      endpointUrl: 'https://other.example/evidence',
    }),
    withDerivedBindingId({
      ...current,
      conformsTo: ['urn:example:profile:other'],
    }),
    withDerivedBindingId({
      ...current,
      evidenceTypeIds: ['urn:example:evidence-type:other'],
      matchedCapability: { kind: 'evidence-type', id: 'urn:example:evidence-type:other' },
      evidenceResolution: {
        ...current.evidenceResolution,
        evidenceTypeIds: ['urn:example:evidence-type:other'],
      },
    }),
    {
      ...current,
      mappingRevision: refreshedDigest,
      evidenceResolution: {
        ...current.evidenceResolution,
        mappingRevision: refreshedDigest,
      },
    },
    withoutEvidenceContext(current),
  ];
  for (const changed of changes) {
    assert.throws(
      () => continueAfterRenewal(selection, changed),
      (error) => error instanceof DiscoveryClientError && error.kind === 'selection-changed',
    );
  }

  assert.throws(
    () => {
      const reselected = selectEvidenceService(
        { catalogRevision: refreshedDigest, items: [] },
        { recordId: selection.recordId, evidenceTypeId: 'urn:example:evidence-type' },
      );
      tokenConstructions += 1;
      nativeCalls += 1;
      return reselected;
    },
    (error) => error instanceof DiscoveryClientError && error.kind === 'no-matching-service',
  );
  assert.equal(tokenConstructions, 0);
  assert.equal(nativeCalls, 0);
});

test('a supported large response remains selectable', () => {
  const identifiers = (name) => Array.from(
    { length: 128 },
    (_, index) => `urn:example:${name}:${String(index).padStart(3, '0')}`,
  );
  const items = Array.from({ length: 200 }, (_, index) => withDerivedBindingId({
    ...service,
    recordId: `record-${String(index).padStart(3, '0')}`,
    serviceId: `urn:example:service:evidence:${String(index).padStart(3, '0')}`,
    jurisdictions: identifiers('jurisdiction'),
    conformsTo: identifiers('profile'),
    evidenceTypeIds: identifiers('evidence'),
  }));
  assert.ok(JSON.stringify(items).length < 16 * 1024 * 1024);

  const selection = selectEvidenceService(
    { catalogRevision: digest, items },
    {
      recordId: 'record-000',
      evidenceTypeId: 'urn:example:evidence:000',
    },
  );
  assert.equal(selection.recordId, 'record-000');
});

test('binding failures expose a stable value-free kind', () => {
  assert.throws(
    () => new DiscoveryClient('http://provider.example.invalid/'),
    (error) => error instanceof DiscoveryClientError && error.kind === 'configuration',
  );

  const cyclic = {};
  cyclic.self = cyclic;
  const client = new DiscoveryClient('https://discovery.example.invalid/');
  assert.throws(
    () => client.selectExact(cyclic, {}),
    (error) => error instanceof DiscoveryClientError && error.kind === 'query',
  );
});

test('a configuration value the sanitizer refuses is a configuration error', () => {
  const baseUrl = 'https://discovery.example.invalid/';
  for (const [label, options] of [
    ['an unsafe integer', { baseUrl, attemptTimeoutMilliseconds: Number.MAX_SAFE_INTEGER + 1 }],
    ['an overflowing response bound', { baseUrl, maximumResponseBytes: 4294967297 }],
    ['a fractional connect timeout', { baseUrl, connectTimeoutMilliseconds: 1.5 }],
    ['a non-finite number', { baseUrl, maximumResponseBytes: Infinity }],
    ['an undefined member', { baseUrl, attemptTimeoutMilliseconds: undefined }],
    ['a null member', { baseUrl, attemptTimeoutMilliseconds: null }],
    ['the retired timeout spelling', { baseUrl, requestTimeoutMilliseconds: 1500 }],
    ['a binary trust bundle', { baseUrl, trustedRootCertificates: Buffer.from('not PEM text') }],
    ['a function', { baseUrl, attemptTimeoutMilliseconds: () => 1500 }],
    ['a date', { baseUrl, attemptTimeoutMilliseconds: new Date(0) }],
    ['a proxy', new Proxy({ baseUrl }, {})],
    ['no configuration', undefined],
  ]) {
    assert.throws(() => new DiscoveryClient(options), (error) => {
      assert.ok(error instanceof DiscoveryClientError, label);
      assert.equal(error.kind, 'configuration', label);
      return true;
    });
  }
});

test('object keys count against the bounded JSON bridge', () => {
  const oversizedKey = 'x'.repeat((16 * 1024 * 1024) + 1);
  assert.throws(
    () => validateSelectionStructure({ [oversizedKey]: null }),
    (error) => error instanceof DiscoveryClientError && error.kind === 'query',
  );
});

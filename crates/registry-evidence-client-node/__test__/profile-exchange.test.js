'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { inspect } = require('node:util');
const { EvidenceClient, EvidenceClientError } = require('..');
const { startStubServer } = require('./helpers/stub-server');
const {
  generateSigningKey,
  signEvidence,
  signSdJwtVcWithStatus,
  requestSpec,
  evidenceFor,
} = require('./helpers/live-signing');

const GOLDEN_JWKS = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', 'tests', 'fixtures', 'jwks.json'), 'utf8'),
);

function key() {
  return {
    ...crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey.export({ format: 'jwk' }),
    alg: 'ES256', kid: 'synthetic-profile-key',
  };
}

async function startProfileStub({ grantTypes, jwks = GOLDEN_JWKS, routes }) {
  let origin;
  const stub = await startStubServer({
    'GET /.well-known/oauth-protected-resource': (_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json', 'registry-posture': 'development' });
      res.end(JSON.stringify({ resource: origin, authorization_servers: [origin],
        jwks_uri: `${origin}/.well-known/evidence/jwks.json`, bearer_methods_supported: ['header'] }));
    },
    'GET /.well-known/oauth-authorization-server': (_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ issuer: origin, token_endpoint: `${origin}/token`,
        grant_types_supported: grantTypes,
        token_endpoint_auth_methods_supported: ['private_key_jwt'] }));
    },
    'GET /.well-known/evidence/jwks.json': (_req, res) => {
      res.writeHead(200, { 'content-type': 'application/jwk-set+json' });
      res.end(JSON.stringify(jwks));
    },
    ...routes,
  });
  origin = stub.baseUrl.slice(0, -1);
  return { stub, origin };
}

function writeClientProfile(directory, {
  origin, clientId, privateKeyVariable, contracts, handle, definition, assuranceProfile, revision,
  responseFormat = 'signed-jws',
}) {
  const profilePath = path.join(directory, 'client.json');
  fs.writeFileSync(profilePath, JSON.stringify({
    apiVersion: 'id.registrystack.org/formats/evidence/client-profile/v1',
    kind: 'EvidenceClientProfile', baseUrl: origin, clientId,
    privateKey: { type: 'environment', variable: privateKeyVariable },
    trust: { type: 'local-loopback-discovery' }, contracts,
    oauth: { clientAssertionAudience: origin, resource: 'urn:registry:evidence', scopes: ['evidence:invoke'] },
    expected: { definitions: { [handle]: {
      configurationRevision: revision, evidenceType: definition.evidenceType,
      purpose: definition.purpose, assuranceProfile, responseFormat,
    } } },
  }), { mode: 0o600 });
  return profilePath;
}

test('profile and exchange compose without losing pins or authority binding', async () => {
  // The contracts file carries an envelope the published definitions document does not.
  const { apiVersion: _apiVersion, kind: _kind, ...contracts } = JSON.parse(fs.readFileSync(path.join(
    __dirname, '..', '..', '..', 'products',
    'breg', 'acceptance', 'farmer-landholding-evidence', 'evidence', 'farmer-contracts.json')));
  const published = { ...contracts, schema: 'registry.evidence-definitions/v1', maximumHolderBoundBatchSize: 1,
    futureMember: { safeToIgnore: true } };
  let revision = contracts.definitions[0].configurationRevision;
  const { stub, origin } = await startProfileStub({
    grantTypes: ['client_credentials', 'urn:ietf:params:oauth:grant-type:token-exchange'],
    jwks: { ...GOLDEN_JWKS, futureMember: { safeToIgnore: true } },
    routes: {
      'POST /token': (_req, res, body) => {
        const form = new URLSearchParams(body.toString());
        assert.equal(form.get('grant_type'), 'urn:ietf:params:oauth:grant-type:token-exchange');
        assert.equal(form.get('resource'), 'urn:registry:evidence');
        assert.equal(form.get('scope'), 'evidence:invoke');
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ access_token: 'staff-token', token_type: 'Bearer', expires_in: 300,
          scope: 'evidence:invoke', issued_token_type: 'urn:ietf:params:oauth:token-type:access_token' }));
      },
      'GET /v1/evidence-definitions': (req, res) => {
        assert.equal(req.headers.authorization, 'Bearer staff-token');
        published.definitions[0].configurationRevision = revision;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify(published));
      },
      'POST /v1/evidence': (req, res) => {
        assert.equal(req.headers.authorization, 'Bearer staff-token');
        res.writeHead(503, { 'content-type': 'application/problem+json' });
        res.end(JSON.stringify({ type: 'about:blank', title: 'synthetic refusal', status: 503 }));
      },
    },
  });
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'evidence-profile-exchange-'));
  try {
    const profilePath = writeClientProfile(directory, {
      origin,
      clientId: 'profile-staff',
      privateKeyVariable: 'UNUSED_PROFILE_EXCHANGE_KEY',
      contracts: { type: 'published' },
      handle: 'farmer-status',
      definition: contracts.definitions[0],
      assuranceProfile: contracts.assuranceProfile,
      revision,
    });
    const profileClient = EvidenceClient.fromProfile(profilePath, key());
    await profileClient.refreshMetadata();
    assert.ok(stub.requests.some(request => request.url === '/.well-known/evidence/jwks.json'));
    assert.equal(stub.requests.filter(request => request.url === '/token').length, 0);

    const authorization = (resource) => ({ exchange: {
      client: { tokenEndpoint: `${origin}/token`, audience: origin, clientId: 'profile-staff',
        clientKey: key(), resource, scopes: ['evidence:invoke'] },
      context: { issuer: 'https://portal.example', subject: 'person-1', audience: origin,
        generation: 'verified-1', deadlineSeconds: Math.floor(Date.now() / 1000) + 120 },
      firstParty: { key: key(), attributes: { registry_actor_kind: 'human' } },
    } });
    class ApplicationClient extends EvidenceClient {}
    const mismatched = ApplicationClient.fromProfileWithAuthorization(profilePath, authorization('urn:wrong'));
    assert.ok(mismatched instanceof ApplicationClient);
    assert.throws(() => mismatched.request({ requirement: 'farmer-status',
      selectors: { 'farmer-number': 'F-123' } }),
    error => error instanceof EvidenceClientError && error.kind === 'configuration');
    await assert.rejects(mismatched.request({ handle: 'farmer-status',
      selectors: { 'farmer-number': 'F-123' } }),
    error => error instanceof EvidenceClientError && error.kind === 'configuration');
    assert.equal(stub.requests.filter(request => request.url === '/token').length, 0);

    const client = EvidenceClient.fromProfileWithAuthorization(profilePath, authorization('urn:registry:evidence'));
    await assert.rejects(client.request({ handle: 'farmer-status',
      selectors: { 'farmer-number': 'F-123' } }), error => error instanceof EvidenceClientError);
    assert.equal(stub.requests.filter(request => request.url === '/token').length, 1);
    assert.equal(stub.requests.filter(request => request.url === '/v1/evidence').length, 1);

    revision = `sha256:${'2'.repeat(64)}`;
    const drifted = EvidenceClient.fromProfileWithAuthorization(profilePath, authorization('urn:registry:evidence'));
    await assert.rejects(drifted.request({ handle: 'farmer-status',
      selectors: { 'farmer-number': 'F-123' } }),
    error => error instanceof EvidenceClientError && error.kind === 'configuration');
    assert.equal(stub.requests.filter(request => request.url === '/v1/evidence').length, 1,
      'definition drift must fail before the Evidence POST');
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
    await stub.close();
  }
});

test('progressive request refuses an over-ceiling multi-field UTF-8 selector before any request', async () => {
  const traceId = '4bf92f3577b34da6a3ce929d0e0e4736';
  const revision = `sha256:${'1'.repeat(64)}`;
  const reviewedContracts = {
    apiVersion: 'id.registrystack.org/formats/evidence/client-contracts/v1',
    kind: 'EvidenceClientContracts',
    assuranceProfile: 'local',
    audience: 'urn:example:node-test:audience',
    issuedBy: 'urn:example:node-test:issuer',
    providedBy: 'urn:example:node-test:provider',
    definitions: [
      {
        handle: 'multi-field-status',
        requirement: 'urn:example:node-test:requirement:multi-field-status:v1',
        configurationRevision: revision,
        kind: 'criterion',
        evidenceType: 'urn:example:node-test:evidence-type:multi-field-status:v1',
        purpose: 'example-decision',
        responseFormats: ['signed-jws'],
        referenceFrameworks: ['urn:example:node-test:framework:multi-field-status:v1'],
        subjects: [
          {
            role: 'subject',
            cardinality: 'one',
            selector: {
              profile: 'multi-field-v1',
              valueOrigin: 'request',
              maximumAggregateBytes: 16,
              fields: [
                { type: 'string', name: 'first_part', minimumBytes: 1, maximumBytes: 16 },
                { type: 'string', name: 'second_part', minimumBytes: 1, maximumBytes: 16 },
              ],
            },
          },
        ],
        concepts: [
          {
            handle: 'status-holds',
            concept: 'urn:example:node-test:concept:status-holds',
            required: true,
            form: { type: 'boolean' },
          },
        ],
      },
    ],
  };
  const { stub, origin } = await startProfileStub({
    grantTypes: ['client_credentials'],
    routes: {
      'POST /token': (_req, res, body) => {
        const form = new URLSearchParams(body.toString('utf8'));
        assert.equal(form.get('grant_type'), 'client_credentials');
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ access_token: 'profile-token', token_type: 'Bearer', expires_in: 300,
          scope: 'evidence:invoke' }));
      },
      'POST /v1/evidence': (req, res) => {
        assert.equal(req.headers.authorization, 'Bearer profile-token');
        res.writeHead(503, { 'content-type': 'application/problem+json' });
        res.end(JSON.stringify({
          type: 'https://id.registrystack.org/problems/registry-evidence/service/unavailable',
          title: 'Service is unavailable',
          status: 503,
          detail: 'the request could not be served',
          code: 'service.unavailable',
          traceId,
        }));
      },
    },
  });
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'evidence-aggregate-ceiling-'));
  try {
    const contractsPath = path.join(directory, 'reviewed-contracts.json');
    fs.writeFileSync(contractsPath, JSON.stringify(reviewedContracts), { mode: 0o600 });
    const profilePath = writeClientProfile(directory, {
      origin,
      clientId: 'profile-client',
      privateKeyVariable: 'UNUSED_PROFILE_AGGREGATE_KEY',
      contracts: { type: 'reviewed', file: 'reviewed-contracts.json' },
      handle: 'multi-field-status',
      definition: reviewedContracts.definitions[0],
      assuranceProfile: reviewedContracts.assuranceProfile,
      revision,
    });

    const client = EvidenceClient.fromProfile(profilePath, key());
    await client.refreshMetadata();
    const requestsAfterRefresh = stub.requests.length;
    assert.equal(stub.requests.filter(request => request.url === '/v1/evidence-definitions').length, 0);
    assert.equal(stub.requests.filter(request => request.url === '/token').length, 0);
    assert.equal(stub.requests.filter(request => request.url === '/v1/evidence').length, 0);

    // Individual fields are each within their 16-byte bound and total 15
    // characters, but their UTF-8 byte sum is 10 + 7 = 17 > 16.
    const firstPart = 'caf\u00e9-1234';
    const overSecondPart = 'r\u00e9sum1';
    const atCeilingSecondPart = 'r\u00e9sum';
    assert.equal(Buffer.byteLength(firstPart, 'utf8'), 10);
    assert.equal(Buffer.byteLength(overSecondPart, 'utf8'), 7);
    assert.equal(Buffer.byteLength(atCeilingSecondPart, 'utf8'), 6);
    assert.equal(firstPart.length + overSecondPart.length, 15);

    await assert.rejects(
      client.request({
        handle: 'multi-field-status',
        selectors: { first_part: firstPart, second_part: overSecondPart },
      }),
      (error) => {
        assert.ok(error instanceof EvidenceClientError);
        assert.equal(error.kind, 'configuration');
        assert.equal(
          error.message,
          'the client cannot be used as configured: the request did not select exactly one complete published definition',
        );
        assert.equal(error.status, undefined);
        assert.equal(error.code, undefined);
        const diagnostics = [error.message, String(error), inspect(error), JSON.stringify(error)].join(' ');
        for (const forbidden of [firstPart, overSecondPart, 'caf\u00e9', 'r\u00e9sum', 'first_part', 'second_part']) {
          assert.ok(!diagnostics.includes(forbidden), `error diagnostics leaked ${forbidden}`);
        }
        return true;
      },
    );
    assert.equal(stub.requests.length, requestsAfterRefresh,
      'over-ceiling selector must fail before any request reaches the stub');
    assert.equal(stub.requests.filter(request => request.url === '/v1/evidence-definitions').length, 0);
    assert.equal(stub.requests.filter(request => request.url === '/token').length, 0);
    assert.equal(stub.requests.filter(request => request.url === '/v1/evidence').length, 0);

    // Positive control: 10 + 6 = 16 UTF-8 bytes reaches POST /v1/evidence.
    await assert.rejects(
      client.request({
        handle: 'multi-field-status',
        selectors: { first_part: firstPart, second_part: atCeilingSecondPart },
      }),
      (error) => {
        assert.ok(error instanceof EvidenceClientError);
        assert.equal(error.kind, 'unavailable');
        assert.equal(error.status, 503);
        assert.equal(error.code, 'service.unavailable');
        return true;
      },
    );
    assert.equal(stub.requests.filter(request => request.url === '/v1/evidence-definitions').length, 0);
    assert.equal(stub.requests.filter(request => request.url === '/token').length, 1);
    const evidenceRequests = stub.requests.filter(request => request.url === '/v1/evidence');
    assert.equal(evidenceRequests.length, 1);
    const evidenceBody = JSON.parse(evidenceRequests[0].body.toString('utf8'));
    assert.deepEqual(evidenceBody.subjects[0].selector.values, {
      first_part: firstPart,
      second_part: atCeilingSecondPart,
    });
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
    await stub.close();
  }
});

// A loopback HTTPS origin with nothing listening on it: a status list there is
// refused at connection, so its status is unavailable.
const CLOSED_PROVIDER = 'https://127.0.0.1:1';

/** Run one progressive `request()` against a stub deployment whose evidence
 * route answers with `answer(spec, requestNonce, signingKey)`, and return the
 * settled outcome. */
async function progressiveOutcome({ responseFormat, providedBy, answer }) {
  const signingKey = generateSigningKey();
  const spec = { ...requestSpec(), providedBy };
  const revision = spec.configurationRevision;
  const reviewedContracts = {
    apiVersion: 'id.registrystack.org/formats/evidence/client-contracts/v1',
    kind: 'EvidenceClientContracts',
    assuranceProfile: spec.expectedAssuranceProfile,
    audience: spec.audience,
    issuedBy: spec.issuedBy,
    providedBy,
    definitions: [{
      handle: 'status-holds',
      requirement: spec.requirement,
      configurationRevision: revision,
      kind: 'criterion',
      evidenceType: spec.evidenceType,
      purpose: spec.purpose,
      responseFormats: [responseFormat],
      referenceFrameworks: ['urn:example:node-test:framework:status:v1'],
      subjects: [{
        role: 'subject',
        cardinality: 'one',
        selector: {
          profile: 'record-lookup-v1',
          valueOrigin: 'request',
          maximumAggregateBytes: 64,
          fields: [{ type: 'string', name: 'record_reference', minimumBytes: 1, maximumBytes: 64 }],
        },
      }],
      concepts: [{
        handle: 'status-holds',
        concept: 'urn:example:node-test:concept:status-holds',
        required: true,
        form: { type: 'boolean' },
      }],
    }],
  };
  const { stub, origin } = await startProfileStub({
    grantTypes: ['client_credentials'],
    jwks: signingKey.jwks,
    routes: {
      'POST /token': (_req, res) => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ access_token: 'profile-token', token_type: 'Bearer', expires_in: 300,
          scope: 'evidence:invoke' }));
      },
      'POST /v1/evidence': (_req, res, body) => {
        const { requestNonce } = JSON.parse(body.toString('utf8'));
        const { contentType, payload } = answer(spec, requestNonce, signingKey);
        res.writeHead(200, { 'content-type': contentType });
        res.end(payload);
      },
    },
  });
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'evidence-progressive-status-'));
  try {
    fs.writeFileSync(path.join(directory, 'reviewed-contracts.json'), JSON.stringify(reviewedContracts),
      { mode: 0o600 });
    const profilePath = writeClientProfile(directory, {
      origin,
      clientId: 'profile-client',
      privateKeyVariable: 'UNUSED_PROGRESSIVE_STATUS_KEY',
      contracts: { type: 'reviewed', file: 'reviewed-contracts.json' },
      handle: 'status-holds',
      definition: reviewedContracts.definitions[0],
      assuranceProfile: reviewedContracts.assuranceProfile,
      revision,
      responseFormat,
    });
    const client = EvidenceClient.fromProfile(profilePath, key());
    return await client
      .request({ handle: 'status-holds', responseFormat, selectors: { record_reference: 'R-001' } })
      .then((result) => ({ result }), (error) => ({ error }));
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
    await stub.close();
  }
}

test('a progressive result without a credential status reports none', async () => {
  const { result, error } = await progressiveOutcome({
    responseFormat: 'signed-jws',
    providedBy: 'urn:example:node-test:provider',
    answer: (spec, nonce, signingKey) => ({
      contentType: 'application/jose+json',
      payload: JSON.stringify(signEvidence(evidenceFor(spec, nonce), signingKey)),
    }),
  });
  assert.equal(error, undefined);
  assert.equal(result.responseFormat, 'signed-jws');
  assert.equal(result.credentialStatus, null);
});

test('a progressive credential whose status list is unavailable is refused by default', async () => {
  const { result, error } = await progressiveOutcome({
    responseFormat: 'sd-jwt-vc',
    providedBy: CLOSED_PROVIDER,
    answer: (spec, nonce, signingKey) => ({
      contentType: 'application/dc+sd-jwt',
      payload: signSdJwtVcWithStatus(evidenceFor(spec, nonce), signingKey, {
        status_list: { idx: 0, uri: `${CLOSED_PROVIDER}/status/v1/lists/AAAAAAAAAAAAAAAAAAAAAA` },
      }),
    }),
  });
  assert.equal(result, undefined);
  assert.ok(error instanceof EvidenceClientError);
  assert.equal(error.kind, 'verification');
  assert.equal(error.code, 'status');
});

'use strict';

// The credential status settings and result, end to end through the native
// client. The stub deployment answers with an SD-JWT VC whose status list is
// an HTTPS URL on its provider's origin where nothing listens, so the list is
// never obtained and the status is unavailable: refused by default, and
// reported as `unavailable` (never `valid`) only when the client accepts it.

const assert = require('node:assert/strict');
const { test } = require('node:test');

const { EvidenceClient, EvidenceClientError } = require('..');
const { startStubServer } = require('./helpers/stub-server');
const {
  generateSigningKey,
  signEvidence,
  signSdJwtVcWithStatus,
  requestSpec,
  evidenceFor,
} = require('./helpers/live-signing');

// A loopback HTTPS origin with nothing listening on it: the status fetch is
// refused at connection, before any byte is exchanged.
const CLOSED_PROVIDER = 'https://127.0.0.1:1';

function sdJwtVcSpec() {
  return { ...requestSpec(), responseFormat: 'sd-jwt-vc', providedBy: CLOSED_PROVIDER };
}

function statusBearingRoute(spec, signingKey) {
  return (req, res, body) => {
    const { requestNonce } = JSON.parse(body.toString('utf8'));
    const credential = signSdJwtVcWithStatus(evidenceFor(spec, requestNonce), signingKey, {
      status_list: { idx: 0, uri: `${CLOSED_PROVIDER}/status/v1/lists/AAAAAAAAAAAAAAAAAAAAAA` },
    });
    res.writeHead(200, { 'content-type': 'application/dc+sd-jwt' });
    res.end(credential);
  };
}

function clientFor(stub, signingKey, overrides = {}) {
  return new EvidenceClient({
    baseUrl: stub.baseUrl,
    trustedJwks: signingKey.jwks,
    revokedKeyIds: [],
    token: { static: 'credential-status-token' },
    ...overrides,
  });
}

function configurationOnly(overrides) {
  return {
    baseUrl: 'https://evidence.example.org',
    trustedJwks: generateSigningKey().jwks,
    revokedKeyIds: [],
    token: { static: 'credential-status-token' },
    ...overrides,
  };
}

function assertConfigurationRefusal(build) {
  assert.throws(build, (error) => {
    assert.ok(error instanceof EvidenceClientError);
    assert.equal(error.kind, 'configuration');
    return true;
  });
}

test('the status list bound takes 1 byte through 4 MiB and refuses 0 and 4194305', () => {
  for (const maximumStatusListBytes of [1, 1_048_576, 4_194_304]) {
    assert.ok(new EvidenceClient(configurationOnly({ maximumStatusListBytes })) instanceof EvidenceClient);
  }
  for (const maximumStatusListBytes of [0, 4_194_305, -1, 1.5, '1024', null]) {
    assertConfigurationRefusal(() => new EvidenceClient(configurationOnly({ maximumStatusListBytes })));
  }
});

test('statusWhenUnavailable is refuse or accept and nothing else', () => {
  for (const statusWhenUnavailable of ['refuse', 'accept']) {
    assert.ok(new EvidenceClient(configurationOnly({ statusWhenUnavailable })) instanceof EvidenceClient);
  }
  for (const statusWhenUnavailable of ['Refuse', 'ignore', '', true, null]) {
    assertConfigurationRefusal(() => new EvidenceClient(configurationOnly({ statusWhenUnavailable })));
  }
});

test('an unavailable status refuses the credential by default and under refuse', async () => {
  const signingKey = generateSigningKey();
  const spec = sdJwtVcSpec();
  const stub = await startStubServer({ 'POST /v1/evidence': statusBearingRoute(spec, signingKey) });
  try {
    for (const overrides of [{}, { statusWhenUnavailable: 'refuse' }]) {
      const client = clientFor(stub, signingKey, overrides);
      await assert.rejects(client.requestAndVerify(client.prepare(spec)), (error) => {
        assert.ok(error instanceof EvidenceClientError);
        assert.equal(error.kind, 'verification');
        assert.equal(error.code, 'status');
        return true;
      });
    }
  } finally {
    await stub.close();
  }
});

test('under accept an unavailable status verifies and reports unavailable', async () => {
  const signingKey = generateSigningKey();
  const spec = sdJwtVcSpec();
  const stub = await startStubServer({ 'POST /v1/evidence': statusBearingRoute(spec, signingKey) });
  try {
    const client = clientFor(stub, signingKey, {
      statusWhenUnavailable: 'accept',
      maximumStatusListBytes: 2048,
    });
    const prepared = client.prepare(spec);
    const verified = await client.requestAndVerify(prepared);
    assert.equal(verified.evidence.requestNonce, prepared.requestNonce);
    assert.equal(verified.credentialStatus, 'unavailable');
  } finally {
    await stub.close();
  }
});

test('a credential without status reports no credential status', async () => {
  const signingKey = generateSigningKey();
  const spec = requestSpec();
  const stub = await startStubServer({
    'POST /v1/evidence': (req, res, body) => {
      const { requestNonce } = JSON.parse(body.toString('utf8'));
      res.writeHead(200, { 'content-type': 'application/jose+json' });
      res.end(JSON.stringify(signEvidence(evidenceFor(spec, requestNonce), signingKey)));
    },
  });
  try {
    const client = clientFor(stub, signingKey, { statusWhenUnavailable: 'accept' });
    const verified = await client.requestAndVerify(client.prepare(spec));
    assert.equal(verified.credentialStatus, undefined);
  } finally {
    await stub.close();
  }
});

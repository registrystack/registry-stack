import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { evidence } from '@registrystack/client-node';

function requireAdult(verified) {
  const answers = verified.evidence.supportedValues;
  if (answers.length !== 1 || answers[0].providesValueFor !== 'urn:example:concept:adult-status:v1' ||
      answers[0].value !== true) {
    throw new Error('Expected a verified adult result');
  }
}

async function request(baseUrl, headersFile) {
  if (!/^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/.test(baseUrl) || new URL(baseUrl).origin !== baseUrl) {
    throw new Error('Use the local Evidence origin http://127.0.0.1:<port>');
  }
  if (existsSync('decision')) throw new Error('Move the previous decision directory before requesting another answer');
  const header = readFileSync(headersFile, 'utf8');
  const match = /^Authorization: Bearer ([A-Za-z0-9._~+/-]+=*)\n?$/.exec(header);
  if (!match) throw new Error('Expected one bearer header from rstack dev');

  const context = JSON.parse(readFileSync('../age-check/.evidence/requests/age-checker/verification.json'));
  if (context.subjectExpectation.mode !== 'pinned' || context.responseFormat !== 'signed-jws') {
    throw new Error('Prepare a pinned signed JWS request for the age checker');
  }
  const policy = context.verificationPolicy;
  const client = new evidence.EvidenceClient({
    baseUrl, trustedJwks: context.trustedJwks, revokedKeyIds: policy.revokedKeyIds,
    token: { static: match[1] },
  });
  const spec = {
    responseFormat: 'signed-jws',
    requirement: policy.requirement, purpose: policy.purpose, audience: policy.audience,
    evidenceType: policy.evidenceType, issuedBy: policy.issuedBy, providedBy: policy.providedBy,
    configurationRevision: policy.configurationRevision,
    expectedAssuranceProfile: policy.expectedAssuranceProfile,
    expectedOutputs: policy.expectedOutputs,
    maximumAssertionLifetimeSeconds: policy.maximumAssertionLifetimeSeconds,
    clockSkewSeconds: policy.clockSkewSeconds,
    subjects: [{ role: 'subject', lookup: 'record-by-id', selectorValues: { 'record-id': 'adult' } }],
    subjectExpectations: { pinned: policy.expectedSubjects },
  };
  const prepared = client.prepare(spec);
  const response = await client.send(prepared);
  const verified = client.verify(prepared, response);
  const seconds = Math.floor(Date.now() / 1000);
  requireAdult(verified);

  // Keep the policy with the fresh nonce that the client actually sent.
  context.verificationPolicy = prepared.policyDocument;
  mkdirSync('decision', { mode: 0o700 });
  const options = { mode: 0o600, flag: 'wx' };
  writeFileSync('decision/context.json', JSON.stringify(context), options);
  writeFileSync('decision/response.jws', response.body, options);
  writeFileSync('decision/time.txt', `${seconds}\n`, options);
  console.log('VERIFIED adult=true');
}

function replay() {
  const context = readFileSync('decision/context.json');
  const response = readFileSync('decision/response.jws');
  const asOfMillis = Number(readFileSync('decision/time.txt', 'utf8')) * 1000;
  requireAdult(evidence.verifyRetainedAsOf(context, response, asOfMillis));
  console.log('REPLAYED adult=true');

  const document = JSON.parse(response);
  document.payload = (document.payload.startsWith('A') ? 'B' : 'A') + document.payload.slice(1);
  const changed = Buffer.from(JSON.stringify(document));
  try {
    evidence.verifyRetainedAsOf(context, changed, asOfMillis);
  } catch (error) {
    if (!(error instanceof evidence.EvidenceClientError) ||
        error.kind !== 'verification' || error.code !== 'signature') throw error;
    console.log('REFUSED signature');
    return;
  }
  throw new Error('Accepted a changed payload');
}

const args = process.argv.slice(2);
if (args.length === 1 && args[0] === 'replay') replay();
else if (args.length === 2) await request(...args);
else throw new Error('Usage: node age-check.mjs <evidence-url> <age-headers> | replay');

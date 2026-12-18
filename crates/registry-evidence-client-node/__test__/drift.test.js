'use strict';

// `client.js`/`client.d.ts` are hand-written, unlike every other file in this
// package: they are not regenerated from `src/lib.rs` the way `index.js`/
// `index.d.ts` are, so nothing forces them to stay honest about the native
// module's actual surface when that surface changes. This is the Node analog
// of the stub-drift check the Python binding carries for the same reason
// (introspect the built module and assert the hand-written stub names
// exactly what exists, and nothing more).

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const wrapper = require('..');
const native = require('../index.js');

// Every synchronous native `EvidenceClient` method `client.js` must patch
// through `wrapSync`, and every asynchronous (Promise-returning) one through
// `wrapAsync`, so a mapped failure normalizes to an `EvidenceClientError`
// instead of throwing the raw JSON-envelope message. If the native surface
// grows, this list (and `client.js`'s own wrapping calls) must grow with it.
const SYNC_METHODS = [
  'prepare',
  'prepareBatch',
  'verify',
  'verifyBatch',
  'verifyAsOf',
  'verifyBatchAsOf',
];
const ASYNC_METHODS = [
  'discover',
  'fetchJwks',
  'refreshMetadata',
  'request',
  'send',
  'sendBatch',
  'requestAndVerify',
  'requestAndVerifyBatch',
  'pendingReinstatements',
  'suspendStatusEntry',
  'revokeStatusEntry',
  'reinstateStatusEntry',
];

const STATIC_METHODS = ['fromProfile', 'fromProfileWithAuthorization'];

function ownMethodNames(prototype) {
  return Object.getOwnPropertyNames(prototype)
    .filter((name) => name !== 'constructor')
    .filter((name) => typeof Object.getOwnPropertyDescriptor(prototype, name).value === 'function');
}

function ownGetterNames(prototype) {
  return Object.getOwnPropertyNames(prototype).filter(
    (name) => typeof Object.getOwnPropertyDescriptor(prototype, name).get === 'function',
  );
}

function clientDeclaration() {
  return fs.readFileSync(path.join(__dirname, '..', 'client.d.ts'), 'utf8');
}

function interfaceFields(name) {
  const declaration = clientDeclaration();
  const start = declaration.indexOf(`export interface ${name} {`);
  assert.notEqual(start, -1, `${name} is missing from client.d.ts`);
  const body = declaration.slice(start, declaration.indexOf('\n}', start));
  return [...body.matchAll(/^  (\w+)[?:]/gm)].map((match) => match[1]);
}

function exclusiveUnionFields(name) {
  const declaration = clientDeclaration();
  const start = declaration.indexOf(`export type ${name} = {`);
  assert.notEqual(start, -1, `${name} is missing from client.d.ts`);
  const split = declaration.indexOf('\n} & (\n', start);
  assert.notEqual(split, -1, `${name} is missing its exclusive union arms in client.d.ts`);
  const end = declaration.indexOf('\n)', split);
  assert.notEqual(end, -1, `${name} has no closing parenthesis in client.d.ts`);

  const shared = [...declaration.slice(start, split).matchAll(/^  (\w+)[?:]/gm)].map((match) => match[1]);
  const unionBody = declaration.slice(split + '\n} & (\n'.length, end);
  const arms = unionBody
    .split(/^  \| \{\n/gm)
    .slice(1)
    .map((body) => {
      const allowed = [];
      const forbidden = [];
      for (const [, field, optional, typeText] of body.matchAll(/^      (\w+)(\??):\s*(.+)$/gm)) {
        if (optional === '?' && typeText.trim() === 'never') {
          forbidden.push(field);
        } else {
          allowed.push(field);
        }
      }
      return { allowed, forbidden };
    });
  assert.ok(arms.length > 0, `${name} declares no union arms in client.d.ts`);
  return { shared, arms };
}

// The configuration members `client.d.ts` names by hand are only honest while
// they are the members `src/convert.rs` actually reads out of the object a
// caller passes. Both readers name every key as a string literal, either as
// the second argument to a `required_*`/`optional_*` helper or as a direct
// `.get("...")`, so the function body is the list.
function configurationKeysRead(functionName) {
  const source = fs.readFileSync(path.join(__dirname, '..', 'src', 'convert.rs'), 'utf8');
  const start = source.indexOf(`fn ${functionName}(`);
  assert.notEqual(start, -1, `${functionName} is missing from src/convert.rs`);
  const end = source.indexOf('\n}\n', start);
  assert.notEqual(end, -1, `${functionName} has no closing brace in src/convert.rs`);
  const body = source.slice(start, end);
  const keys = new Set();
  for (const match of body.matchAll(/object, "(\w+)"|\.get\("(\w+)"\)/g)) {
    keys.add(match[1] ?? match[2]);
  }
  return [...keys].sort();
}

// The exchange configuration members `client.d.ts` names by hand are read by
// `exchange_config.rs` in `registry-platform-httputil`, not by `src/convert.rs`:
// the binding hands that object through after enforcing the Node spelling.
// The shared parser also accepts second-valued snake-case fields for Python;
// those serialize to camel case internally but are deliberately not part of
// the public Node surface. The remaining struct fields are the Node list.
function exchangeParserFields(structName) {
  const source = fs.readFileSync(
    path.join(__dirname, '..', '..', 'registry-platform-httputil', 'src', 'client', 'exchange_config.rs'),
    'utf8',
  );
  const start = source.indexOf(`struct ${structName} {`);
  assert.notEqual(start, -1, `${structName} is missing from exchange_config.rs`);
  const body = source.slice(start, source.indexOf('\n}\n', start));
  return [...body.matchAll(/^    (\w+): /gm)]
    .map((match) => match[1].replace(/_(\w)/g, (_, letter) => letter.toUpperCase()))
    .filter((field) => !['attemptTimeoutSeconds', 'connectTimeoutSeconds'].includes(field))
    .sort();
}

test('every native EvidenceClient method is accounted for as sync or async', () => {
  const actual = ownMethodNames(native.EvidenceClient.prototype).sort();
  const expected = [...SYNC_METHODS, ...ASYNC_METHODS].sort();
  assert.deepEqual(
    actual,
    expected,
    'the native EvidenceClient surface changed; update SYNC_METHODS/ASYNC_METHODS and the ' +
      'matching wrapSync/wrapAsync calls in client.js',
  );
});

test('every native EvidenceClient static method is normalized by the wrapper', () => {
  const actual = Object.getOwnPropertyNames(native.EvidenceClient)
    .filter((name) => !['length', 'name', 'prototype'].includes(name))
    .filter((name) => typeof native.EvidenceClient[name] === 'function')
    .sort();
  assert.deepEqual(
    actual,
    STATIC_METHODS,
    'the native EvidenceClient static surface changed; update client.js and client.d.ts',
  );
  for (const name of STATIC_METHODS) {
    assert.equal(typeof wrapper.EvidenceClient[name], 'function');
  }
});

test('every native prepared and raw response getter is wrapped', () => {
  assert.deepEqual(ownGetterNames(native.PreparedEvidenceRequest.prototype).sort(), [
    'policyDocument',
    'requestNonce',
    'subjectExpectations',
  ]);
  assert.deepEqual(ownGetterNames(native.RawEvidenceResponse.prototype).sort(), ['body', 'traceId']);
  assert.deepEqual(ownGetterNames(native.PreparedEvidenceRequestBatch.prototype).sort(), [
    'count',
    'policyDocuments',
    'requestNonces',
    'subjectExpectations',
  ]);
  assert.deepEqual(ownGetterNames(native.RawEvidenceRequestBatchResponse.prototype).sort(), [
    'body',
    'traceId',
  ]);
});

test('every native SdJwtVcBatchResponse member is wrapped', () => {
  // Reading an envelope is the native constructor, so `client.js` subclasses
  // this one rather than patching it, the way it does for `EvidenceClient`.
  assert.notEqual(wrapper.SdJwtVcBatchResponse, native.SdJwtVcBatchResponse);
  assert.ok(wrapper.SdJwtVcBatchResponse.prototype instanceof native.SdJwtVcBatchResponse);
  assert.deepEqual(ownMethodNames(native.SdJwtVcBatchResponse.prototype).sort(), [
    'credentialForHolderKey',
  ]);
  assert.deepEqual(ownGetterNames(native.SdJwtVcBatchResponse.prototype).sort(), [
    'count',
    'credentials',
  ]);
});

test('every native progressive result getter is wrapped', () => {
  assert.equal(wrapper.AudienceScopedResult, native.AudienceScopedResult);
  assert.deepEqual(ownGetterNames(native.AudienceScopedResult.prototype).sort(), [
    'assertion',
    'credential',
    'credentialStatus',
    'evidence',
    'responseFormat',
    'retainedVerification',
    'subjectContinuity',
    'traceId',
    'value',
    'values',
  ]);
});

test('every class client.js exports is declared in client.d.ts or index.d.ts', () => {
  const clientDeclaration = fs.readFileSync(path.join(__dirname, '..', 'client.d.ts'), 'utf8');
  const indexDeclaration = fs.readFileSync(path.join(__dirname, '..', 'index.d.ts'), 'utf8');
  for (const name of Object.keys(wrapper)) {
    const pattern = new RegExp(`\\b${name}\\b`);
    assert.ok(
      pattern.test(clientDeclaration) || pattern.test(indexDeclaration),
      `neither client.d.ts nor index.d.ts mentions '${name}', which client.js exports`,
    );
  }
});

test('the public entry point excludes generated loader-only diagnostics', () => {
  const clientDeclaration = fs.readFileSync(path.join(__dirname, '..', 'client.d.ts'), 'utf8');
  assert.equal(Object.hasOwn(wrapper, '__napiBindingTarget'), false);
  assert.doesNotMatch(clientDeclaration, /export \* from ['"]\.\/index['"]/);
  assert.doesNotMatch(clientDeclaration, /\b__napiBindingTarget\b/);
});

test('the handwritten request-batch input types preserve the common and item field boundary', () => {
  assert.deepEqual(interfaceFields('EvidenceRequestBatchItemSpec'), [
    'subjects',
    'subjectExpectations',
  ]);
  assert.deepEqual(interfaceFields('EvidenceRequestBatchSpec'), [
    'requirement',
    'purpose',
    'audience',
    'evidenceType',
    'issuedBy',
    'providedBy',
    'configurationRevision',
    'expectedAssuranceProfile',
    'expectedOutputs',
    'maximumAssertionLifetimeSeconds',
    'clockSkewSeconds',
    'acceptedChannels',
    'maximumCredentialAgeSeconds',
    'items',
  ]);
});

test('the handwritten client configuration names exactly the keys the binding reads', () => {
  // `token` and `authorization` are read by `token_provider_from_json`, which
  // `config_from_json` delegates to, and sit in mutually exclusive union arms.
  const sharedRead = configurationKeysRead('config_from_json');
  const { shared, arms } = exclusiveUnionFields('EvidenceClientConfig');
  assert.deepEqual(shared.sort(), sharedRead);
  assert.deepEqual(arms, [
    { allowed: ['token'], forbidden: ['authorization'] },
    { allowed: ['authorization'], forbidden: ['token'] },
  ]);
  const declared = [...new Set([...shared, ...arms.flatMap((arm) => arm.allowed)])].sort();
  assert.deepEqual(declared, [...sharedRead, 'token', 'authorization'].sort());
});

test('the handwritten token configuration covers exactly the sources the binding accepts', () => {
  const sources = configurationKeysRead('token_provider_from_json').filter(
    (key) => !['token', 'authorization', 'exchange'].includes(key),
  );
  const declaration = clientDeclaration();
  const start = declaration.indexOf('export type EvidenceTokenConfig =');
  assert.notEqual(start, -1, 'EvidenceTokenConfig is missing from client.d.ts');
  const union = declaration.slice(start).split('\n\n')[0];
  const declared = [...union.matchAll(/\| \{ (\w+):/g)].map((match) => match[1]).sort();
  assert.deepEqual(declared, sources);
});

test('the handwritten private-key-JWT configuration names exactly the keys the binding reads', () => {
  assert.deepEqual(
    interfaceFields('PrivateKeyJwtConfig').sort(),
    configurationKeysRead('private_key_jwt_provider_from_json'),
  );
});

test('the generated request-batch result remains an available/notAvailable union', () => {
  const declaration = fs.readFileSync(path.join(__dirname, '..', 'index.d.ts'), 'utf8');
  assert.match(
    declaration,
    /export type VerifiedEvidenceRequestBatchItem =\s*\| \{ status: 'available'; verified: VerifiedEvidence \}\s*\| \{ status: 'notAvailable' \}/,
  );
});

test('the exports map is the only resolvable entry point, not index.js', () => {
  // `package.json`'s `exports` map exists to stop a caller from reaching the
  // raw native module (and its unpatched, JSON-message errors) through a
  // subpath require that bypasses `client.js`. A package with an `exports`
  // map can self-reference by its own name, so this asserts both halves from
  // inside the package itself: the package name resolves to the same wrapper
  // `require('..')` gives, and the subpath `index.js` no longer resolves at
  // all.
  const byName = require('@registrystack/evidence-client');
  assert.equal(byName.EvidenceClient, wrapper.EvidenceClient);
  assert.throws(
    () => require('@registrystack/evidence-client/index.js'),
    (error) => error.code === 'ERR_PACKAGE_PATH_NOT_EXPORTED',
  );
});

test('client.d.ts declares no EvidenceClientError field client.js never sets', () => {
  // The exact field list `normalize` copies onto a new `EvidenceClientError`,
  // plus `kind`, which the constructor always sets directly.
  const settableFields = [
    'kind',
    'status',
    'code',
    'problemType',
    'traceId',
    'retryAfterSeconds',
    'transportKind',
    'tokenKind',
  ];
  const declaration = fs.readFileSync(path.join(__dirname, '..', 'client.d.ts'), 'utf8');
  const classBody = declaration.slice(declaration.indexOf('class EvidenceClientError'));
  const declaredFields = [...classBody.matchAll(/readonly (\w+)[?:]/g)].map((match) => match[1]);
  assert.ok(declaredFields.length > 0, 'no fields were found; client.d.ts may have been reshaped');
  for (const field of declaredFields) {
    assert.ok(
      settableFields.includes(field),
      `client.d.ts declares '${field}' but client.js's EvidenceClientError never sets it`,
    );
  }
});

test('the handwritten exchange client configuration names exactly the keys the parser accepts', () => {
  assert.deepEqual(
    interfaceFields('EvidenceExchangeClientConfig').sort(),
    exchangeParserFields('KeyClient'),
  );
});

test('the handwritten remote assertion source names exactly the keys the parser accepts', () => {
  assert.deepEqual(
    interfaceFields('EvidenceExchangeRemoteSourceConfig').sort(),
    exchangeParserFields('Remote'),
  );
});

test('the handwritten exchange context names exactly the keys the parser accepts', () => {
  assert.deepEqual(
    interfaceFields('EvidenceExchangeContext').sort(),
    exchangeParserFields('Context'),
  );
});

test('the handwritten exchange authorization configuration names exactly the keys the parser accepts', () => {
  const { shared, arms } = exclusiveUnionFields('EvidenceExchangeAuthorizationConfig');
  assert.deepEqual(shared, ['client']);
  assert.deepEqual(arms, [
    { allowed: ['context', 'firstParty'], forbidden: ['remote'] },
    { allowed: ['context', 'remote'], forbidden: ['firstParty'] },
  ]);
  const declared = [...new Set([...shared, ...arms.flatMap((arm) => arm.allowed)])].sort();
  assert.deepEqual(declared, exchangeParserFields('Config'));
});

#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Synthetic native acceptance. Existing fixture BReg stays owned by its launcher.
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdir, readFile } from 'node:fs/promises';
import { resolve, join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual, parseArgs } from 'node:util';
import { authorization, command, exchange, hash, loopback, portalCheckout, privateFile, ready, relay, reservedPort, secret, sleep, sourceSnapshot, start } from './payment-native-support.mjs';

const argumentNames = ['fixture', 'bin-dir', 'simulator-bin', 'admin-url-file', 'ca-file', 'state-dir', 'build-record'];
const options = parseArgs({ options: Object.fromEntries(argumentNames.map((name) => [name, { type: 'string' }])) }).values;
for (const name of argumentNames) assert(options[name], `--${name} is required`);
const repository = fileURLToPath(new URL('../../..', import.meta.url));
const root = resolve(options['state-dir']);
const binaries = resolve(options['bin-dir']);
const simulatorBin = resolve(options['simulator-bin']);
await mkdir(root, { mode: 0o700 }); // A new private run only; no overwrites or cleanup of other runs.
const secrets = join(root, 'secrets'); await mkdir(secrets, { mode: 0o700 });
const fixture = JSON.parse(await readFile(options.fixture, 'utf8'));
assert.equal(fixture.mode, 'synthetic-loopback-only');
const bregOrigin = loopback(fixture.baseUrl);
await exchange('GET', `${bregOrigin}/ready`);
const admin = new URL(await secret(options['admin-url-file']));
assert(['postgres:', 'postgresql:'].includes(admin.protocol) && ['127.0.0.1', 'localhost', '[::1]'].includes(admin.hostname), 'owned loopback PostgreSQL is required');
await privateFile(join(secrets, 'postgres-ca'), await readFile(options['ca-file']));
await privateFile(join(secrets, 'registry-token'), await secret(fixture.credentials.paymentAdapter));
// Bind and receipt each run as their own BReg client; the shared pair reads bills.
const billingToken = await secret(fixture.credentials.billingService);
const decisionToken = await secret(fixture.credentials.paymentDecisionReporter);
await privateFile(join(secrets, 'registry-decision-token'), decisionToken);
const binderToken = await secret(fixture.credentials.paymentBinder);
const reporterToken = await secret(fixture.credentials.paymentReporter);
await privateFile(join(secrets, 'registry-binder-token'), binderToken);
await privateFile(join(secrets, 'registry-reporter-token'), reporterToken);
await privateFile(join(secrets, 'provider-token'), randomBytes(32).toString('hex'));
await privateFile(join(secrets, 'changed-provider-token'), randomBytes(32).toString('hex'));
for (const name of ['state-key', 'admission-key', 'audit-key']) await privateFile(join(secrets, name), randomBytes(32));
let issuer;
const reporter = await secret(fixture.credentials.paymentAdapter);
const serviceToken = await secret(fixture.credentials.issuanceService);
const readOnlyToken = await secret(fixture.credentials.serviceCoordinator);
let paymentToken;
const suffix = randomUUID().replaceAll('-', '').slice(0, 12);
const handles = []; const relays = []; const evidence = { mode: 'synthetic-native', checks: [] };
let adapter; let simulator; let coordinator;
function check(name) { evidence.checks.push(name); console.log(`PASS ${name}`); }
function sql(text, url = admin) {
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith('PG')));
  Object.assign(env, { PGHOST: url.hostname.replaceAll('[', '').replaceAll(']', ''), PGPORT: url.port || '5432',
    PGUSER: decodeURIComponent(url.username), PGPASSWORD: decodeURIComponent(url.password), PGDATABASE: url.pathname.slice(1),
    PGSSLMODE: 'verify-full', PGSSLROOTCERT: resolve(options['ca-file']), PGCONNECT_TIMEOUT: '5' });
  return command('psql', ['--no-psqlrc', '-X', '-q', '-A', '-t', '-v', 'ON_ERROR_STOP=1'], { env, input: text, json: false });
}
async function database(kind) {
  const name = `payment_${kind}_${suffix}`; const migration = `${name}_m`; const runtime = `${name}_r`;
  const password = randomBytes(24).toString('hex');
  sql(`CREATE ROLE ${migration} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '${password}';
CREATE ROLE ${runtime} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '${password}';
CREATE DATABASE ${name} OWNER ${migration} ENCODING 'UTF8' TEMPLATE template0;`);
  const owner = new URL(admin); owner.pathname = `/${name}`;
  sql(`ALTER SCHEMA public OWNER TO ${migration}; REVOKE ALL ON SCHEMA public FROM PUBLIC; GRANT USAGE ON SCHEMA public TO ${runtime};`, owner);
  const url = (role) => { const value = new URL(owner); value.username = role; value.password = password; value.search = '?sslmode=require'; return value.toString(); };
  await privateFile(join(secrets, `${kind}-migration`), url(migration));
  await privateFile(join(secrets, `${kind}-runtime`), url(runtime));
  return { name, migration, runtime, owner };
}
// Coordinator runs in development posture like the simulator-backed Adapter: a
// production Coordinator refuses every response a development peer marks.
function ctl(args) { return command(join(binaries, 'coordinatorctl'), ['--format', 'json', '--posture', 'development', ...args]); }
const simDatabase = join(root, 'simulator.sqlite');
let simulatorPort; let adapterPort; let coordinatorPort;
let adapterOrigin; let coordinatorOrigin; let collectionPath;
let runtimePath; let paymentsPath; let configuration; let simulatorProxy; let registryProxy; let coordinatorProxy;
function simControl(args) { return command(simulatorBin, [...args, '--database', simDatabase], { json: args[0] === 'inspect-collections' }); }
const ledger = () => simControl(['inspect-collections']);
const providerRequests = () => simulatorProxy.records.filter((record) => record.path === '/rtpRequest').length;
const receiptActions = () => registryProxy.records.filter((record) => record.path === `/v1/actions/${fixture.receipt.action}`).length;
const fee = { value: '25.00', currency: 'USD', scale: 2 };
const returnUrl = 'https://portal.example.test/payment-return';
async function startSimulator() {
  simulator = start(simulatorBin, ['serve', '--manual', '--database', simDatabase, '--token-file', join(secrets, 'provider-token'), '--port', String(simulatorPort), '--return-url', returnUrl], join(root, 'simulator.log'));
  handles.push(simulator); await ready(`http://127.0.0.1:${simulatorPort}/healthz`, simulator);
}
async function startAdapter() {
  adapter = start(join(binaries, 'adapter'), ['serve', '--runtime-config', runtimePath, '--payments-config', paymentsPath, '--posture', 'development'], join(root, `adapter-${handles.length}.log`));
  handles.push(adapter); await ready(`${collectionPath}/${randomUUID()}`, adapter, [401]);
}
async function restartAdapter() { await adapter.stop(); await startAdapter(); }
async function submitBill(requestId, key, expected = [200]) {
  const input = { institutionId: 'institution-a', serviceId: 'licence-issuance', requestId,
    payerId: 'synthetic-payer', payerFinancialAddress: '+99123456789', billDigest: hash(requestId), simulation: true };
  return exchange('POST', bregOrigin + fixture.create.path, { token: serviceToken, body: { input }, key, expected });
}
async function createBill(label) {
  const requestId = `${label}-${suffix}`;
  const response = await submitBill(requestId, requestId);
  return { billId: response.body.results.bill.recordId, billVersion: 1, requestId, issuanceId: randomUUID() };
}
const intent = (bill) => ({ billId: bill.billId, billVersion: bill.billVersion });
async function readBill(bill, profile = fixture.readProfile, token = reporter) {
  const response = await exchange('GET', `${bregOrigin}/v1/records/${fixture.recordRoute}/${bill.billId}?accessProfile=${profile}`, { token });
  return response.body.data.domainData;
}
function collectionBinding(bill, record) {
  assert.equal(record.institutionId, 'institution-a'); assert.equal(record.serviceId, 'licence-issuance');
  assert.equal(record.requestId, bill.requestId); assert.equal(record.billVersion, bill.billVersion);
  assert.equal(record.paymentState, 'attempt-bound');
  assert(record.paymentAttemptId && record.providerBindingRevision);
  assert(!record.paymentReceiptId && !record.providerReference && !record.receiptDigest);
  return { ...intent(bill), collectionId: record.paymentAttemptId, bindingRevision: record.providerBindingRevision, simulation: true };
}
const billingView = (bill) => readBill(bill, fixture.successor.profile, billingToken);
async function prepareBillAction(action, token, input) {
  const path = `/v1/actions/${action.action}/target-conditions?accessProfile=${action.profile}`;
  const conditions = await exchange('POST', bregOrigin + path, { token, body: { input: { billId: input.billId } } });
  const body = { input, preconditions: conditions.body.preconditions };
  return (key, expected) => exchange('POST', bregOrigin + action.path,
    { token, body, key: `${key}-${suffix}`, expected });
}
async function prepareSuccessor(bill, changes = {}) {
  const { paymentState, successorBillId, ...facts } = await billingView(bill);
  assert(paymentState);
  // Even a billing client naming the exact attempt cannot supply its own decision.
  const input = { ...facts, billId: bill.billId, payerDecision: facts.payerDecision ?? 'payer-cancelled', ...changes };
  return prepareBillAction(fixture.successor, billingToken, input);
}
async function assertFailureFinal(bill, retained, key, paidBill) {
  const { paymentState, payerDecision, ...facts } = retained;
  assert.equal(paymentState, 'attempt-bound');
  const { billDigest, paymentAttemptId, providerBindingRevision } = facts;
  const decision = await prepareBillAction(fixture.decision, decisionToken,
    { ...intent(bill), billDigest, paymentAttemptId, providerBindingRevision, payerDecision });
  // This invoke-only grant receives no detail about the failed field guard.
  assert.equal((await decision(`${key}-duplicate-decision`, [412])).body.code, 'precondition.failed');
  // Even the receipt reporter cannot attach a previously settled payment to this failed version.
  const { paymentReceiptId, providerReference, receiptDigest } = paidBill;
  const lateReceipt = await prepareBillAction(fixture.receipt, reporterToken,
    { ...facts, billId: bill.billId, paymentReceiptId, providerReference, receiptDigest });
  const refusal = await lateReceipt(`${key}-late-receipt`, [412]);
  assert.equal(refusal.body.code, 'action.guard-failed');
  assert.equal(refusal.body.guardReason, 'decision-already-recorded');
  assert(isDeepStrictEqual(await readBill(bill), retained), 'a refused report changed the original bill');
}
async function denySuccessor(bill, key, changes) {
  const invoke = await prepareSuccessor(bill, changes);
  const refusal = await invoke(`deny-${key}`, [412]);
  assert.equal(refusal.body.code, 'action.guard-failed');
}
async function authorizeSuccessor(bill, keyPrefix, reason) {
  const original = await billingView(bill);
  assert(!original.successorBillId && original.payerDecision === reason);
  // BReg checks the proposed Create against the billing grant before field guards.
  const outside = await prepareSuccessor(bill, { institutionId: 'institution-b' });
  assert.equal((await outside(`deny-${keyPrefix}-institutionId`, [403])).body.code, 'write.outside-boundary');
  for (const [field, value] of Object.entries({ paymentAttemptId: randomUUID(), providerBindingRevision: 'other',
    payerDecision: reason === 'payer-cancelled' ? 'payer-rejected' : 'payer-cancelled', payerId: 'other-payer',
    payerFinancialAddress: '+99123456780', requestId: 'other-request', billVersion: bill.billVersion + 1, billDigest: hash('other-bill'),
    serviceId: 'other-service', tariffId: 'other-tariff', tariffVersion: 2, tariffDigest: hash('other-tariff'),
    amountMinor: 2501, currency: 'EUR', currencyScale: 3, simulation: false })) {
    await denySuccessor(bill, `${keyPrefix}-${field}`, { [field]: value });
  }
  assert(isDeepStrictEqual(await billingView(bill), original), 'a refused successor changed the predecessor');
  const invoke = await prepareSuccessor(bill);
  const keys = [`${keyPrefix}-successor-a`, `${keyPrefix}-successor-b`];
  const replies = await Promise.all(keys.map((key) => invoke(key, [200, 412])));
  assert.deepEqual(replies.map((reply) => reply.status).sort(), [200, 412]);
  const winner = replies.findIndex((reply) => reply.status === 200);
  const result = replies[winner];
  assert(isDeepStrictEqual(await invoke(keys[winner]), result), 'billing replay changed the successor');
  const billId = result.body.results.successor.recordId;
  assert(billId && billId !== bill.billId);
  assert(isDeepStrictEqual(await billingView(bill), { ...original, successorBillId: billId }), 'predecessor changed');
  await denySuccessor(bill, `${keyPrefix}-already-linked`);
  const successor = { ...bill, billId, billVersion: bill.billVersion + 1 };
  assert(isDeepStrictEqual(await billingView(successor), { ...original, billVersion: successor.billVersion,
    paymentState: 'due-unbound', paymentAttemptId: null, providerBindingRevision: null, payerDecision: null,
    successorBillId: null }), 'successor changed the application or fee');
  return successor;
}
async function assertReserved(bill, bound, key) {
  if (!bound.payerDecision) await denySuccessor(bill, key);
  const duplicate = await submitBill(bill.requestId, `create-${key}-${suffix}`, [409]);
  assert.equal(duplicate.body.code, 'mutation.conflict');
  assert.equal((await report(bound.paymentAttemptId, key, [409])).body.code, 'adapter.payment.conflict');
  assert.equal((await issue(bill, 'absent-receipt', `issue-${key}`, [412])).body.code, 'action.guard-failed');
  assert(isDeepStrictEqual(await readBill(bill), bound), 'the original application and attempt must remain bound');
}
async function collect(bill, key, expected = [202], token = paymentToken, extra = {}) {
  return exchange('POST', collectionPath, { token, body: { ...intent(bill), ...extra }, key, expected });
}
async function observe(id, expected = [200], token = paymentToken) {
  return exchange('GET', `${collectionPath}/${id}`, { token, expected });
}
async function report(id, key, expected = [200]) {
  return exchange('POST', `${collectionPath}/${id}/record-receipt`, { token: paymentToken, body: { collectionId: id }, key, expected });
}
async function issue(bill, receipt, key, expected = [200]) {
  const input = { ...intent(bill), requestId: bill.requestId, paymentReceiptId: receipt, issuanceId: bill.issuanceId };
  const invoke = await prepareBillAction(fixture.issue, serviceToken, input);
  const result = await invoke(key, expected);
  if (result.status === 200) {
    // Exact replay uses the original target conditions, even after issuance.
    assert(isDeepStrictEqual(await invoke(key, expected), result), 'issuance replay changed the Action result');
  }
  return result;
}

const visit = async (destination) => {
  assert(typeof destination === 'string' && URL.canParse(destination), 'expected a checkout destination');
  const url = new URL(destination);
  assert(url.origin === simulatorProxy.url && url.href === url.origin + url.pathname
    && /^\/pay\/[0-9a-f-]{36}$/.test(url.pathname), 'unexpected payment page');
  const page = await fetch(destination, { redirect: 'manual', signal: AbortSignal.timeout(5000) });
  assert.equal(page.status, 200);
  assert.equal(page.headers.get('cache-control'), 'no-store');
  const html = await page.text();
  assert(!html.includes('synthetic-payer') && !html.includes('+99123456789'));
  const form = html.match(/name="token" value="([^"]+)"/);
  assert(form, 'expected a payable form');
  return form[1];
};
const decide = (destination, token, decision) => fetch(destination, { method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(5000),
  body: new URLSearchParams({ token, decision }), headers: { 'Content-Type': 'application/x-www-form-urlencoded' } });
async function paySuccessor(bill, keyPrefix, before, requests, reports) {
  const accepted = (await collect(bill, `${keyPrefix}-next`)).body;
  assert.deepEqual((await collect(bill, `${keyPrefix}-next-replay`)).body, accepted);
  const bound = await readBill(bill);
  assert.deepEqual(accepted, collectionBinding(bill, bound));
  const id = accepted.collectionId;
  await exchange('POST', `${collectionPath}/${id}/checkout`, { body: intent(bill), expected: [404],
    token: issuer.token('another-subject', 'urn:registry:payment-adapter', 'payments:collect') });
  const { destination } = (await exchange('POST', `${collectionPath}/${id}/checkout`,
    { token: paymentToken, body: intent(bill) })).body;
  const form = await visit(destination);
  assert.equal((await decide(destination, form, 'pay')).status, 303);
  assert.equal((await decide(destination, form, 'pay')).status, 200);
  const paid = ledger();
  assert.equal(paid.requestCount, before.requestCount + bill.billVersion);
  assert.equal(paid.payments.length, before.payments.length + 1);
  const added = paid.payments.filter((entry) => !before.payments.some((prior) => prior.PaymentReferenceID === entry.PaymentReferenceID));
  assert.equal(added.length, 1);
  assert(new URL(destination).pathname === `/pay/${added[0].transferRequestId}`, 'payment belongs to another checkout');
  const [{ PaymentReferenceID: providerReference, amount, currency }] = added;
  assert.equal(amount, 25); assert.equal(currency, fee.currency); assert.match(providerReference, /^SIM-.+/);
  const confirmed = { ...accepted, state: 'confirmed', money: fee, providerReference };
  assert.deepEqual((await observe(id)).body, confirmed);

  const key = `${keyPrefix}-receipt`;
  registryProxy.drop(`/v1/actions/${fixture.receipt.action}`);
  assert.equal((await report(id, key, [503])).body.code, 'adapter.payment.outcome-unknown');
  const committed = await readBill(bill);
  const { paymentReceiptId, receiptDigest } = committed;
  assert(paymentReceiptId); assert.match(receiptDigest, /^[a-f0-9]{64}$/);
  assert(isDeepStrictEqual(committed, { ...bound, paymentState: 'paid', providerReference, paymentReceiptId, receiptDigest }),
    'the successor receipt must bind exactly the paid attempt');
  await denySuccessor(bill, `${keyPrefix}-paid`);
  await restartAdapter();
  const receipt = { ...accepted, money: fee, providerReference, receiptId: paymentReceiptId };
  assert.deepEqual((await report(id, key)).body, receipt);
  assert.deepEqual((await report(id, `${key}-fresh`)).body, receipt);
  await issue(bill, paymentReceiptId, `${keyPrefix}-issue`);
  await restartAdapter();
  const second = await issue({ ...bill, issuanceId: randomUUID() }, paymentReceiptId, `${keyPrefix}-issue-again`, [412]);
  assert.equal(second.body.code, 'action.guard-failed');
  const issued = await readBill(bill, fixture.issue.profile, serviceToken);
  assert.equal(issued.issuanceId, bill.issuanceId); assert.equal(issued.requestId, bill.requestId);
  assert(isDeepStrictEqual(await readBill(bill), { ...committed, paymentState: 'issued' }), 'issuance changed the receipt');
  await denySuccessor(bill, `${keyPrefix}-issued`);
  assert.deepEqual((await observe(id)).body, confirmed);
  assert.deepEqual((await report(id, key)).body, receipt);
  assert.equal(receiptActions(), reports + 1); assert.equal(providerRequests(), requests + bill.billVersion);
  assert(isDeepStrictEqual(ledger(), paid), 'replay changed the successor payment');
  return paid;
}

async function independentStores(originalConfiguration) {
  const prior = ledger(); const collections = [];
  simControl(['collection-scenario', '--outcome', 'paid']);
  const configPath = join(root, 'independent-payments.yaml');
  await privateFile(configPath, originalConfiguration);
  for (const kind of ['independent_a', 'independent_b']) {
    const db = await database(kind); evidence.databases.push(db.name);
    const port = reservedPort(); const origin = `http://127.0.0.1:${port}`;
    const runtime = JSON.parse(await readFile(runtimePath, 'utf8'));
    runtime.id = `${kind.replaceAll('_', '-')}-${suffix}`;
    runtime.listener.bind = `127.0.0.1:${port}`;
    runtime.database.runtimeUrlRef = `secret:file/${kind}-runtime`;
    runtime.database.migrationUrlRef = `secret:file/${kind}-migration`;
    const path = join(root, `${kind}-runtime.yaml`); await privateFile(path, runtime);
    const process = start(join(binaries, 'adapter'), ['serve', '--runtime-config', path, '--payments-config', configPath, '--posture', 'development'], join(root, `${kind}.log`));
    handles.push(process);
    const route = `${origin}/v1/payments/licence-fees/collections`;
    await ready(`${route}/${randomUUID()}`, process, [401]);
    const bill = await createBill(kind);
    const accepted = (await exchange('POST', route, { token: paymentToken, body: intent(bill), key: kind, expected: [202] })).body;
    assert.deepEqual((await exchange('POST', route, { token: paymentToken, body: intent(bill), key: `${kind}-repeat`, expected: [202] })).body, accepted);
    collections.push({ route, bill, accepted });
  }
  // Both fresh stores start from identical provider scope, payer and amount.
  assert.notEqual(collections[0].accepted.collectionId, collections[1].accepted.collectionId);
  assert.equal(ledger().requestCount, prior.requestCount + 2, 'independent bills must create two provider requests');
  simControl(['advance', '--steps', '2']);
  const receipts = [];
  for (const { route, bill, accepted } of collections) {
    const path = `${route}/${accepted.collectionId}`;
    const observation = (await exchange('GET', path, { token: paymentToken })).body;
    assert.equal(observation.state, 'confirmed');
    const receipt = (await exchange('POST', `${path}/record-receipt`, { token: paymentToken, body: { collectionId: accepted.collectionId }, key: 'independent-receipt' })).body;
    assert.equal((await readBill(bill)).paymentReceiptId, receipt.receiptId);
    receipts.push(receipt);
  }
  assert.notEqual(receipts[0].receiptId, receipts[1].receiptId);
  assert.notEqual(receipts[0].providerReference, receipts[1].providerReference);
  const payments = ledger().payments.filter((payment) => receipts.some((receipt) => receipt.providerReference === payment.PaymentReferenceID));
  assert.equal(payments.length, 2);
  for (const field of ['transferRequestId', 'RequestId', 'rtpId', 'billId']) assert.notEqual(payments[0][field], payments[1][field]);
  assert.equal(ledger().payments.length, prior.payments.length + 2);
  evidence.independentStores = { collections: collections.map(({ bill, accepted }) => ({ bill, accepted })), payments };
  check('independent Adapter databases preserve distinct same-payer same-amount bills and provider payments');
}

try {
  issuer = await authorization(secrets);
  paymentToken = issuer.token('direct-service', 'urn:registry:payment-adapter', 'payments:collect', 'direct-service');
  simulatorPort = reservedPort(); adapterPort = reservedPort(); coordinatorPort = reservedPort();
  adapterOrigin = `http://127.0.0.1:${adapterPort}`; coordinatorOrigin = `http://127.0.0.1:${coordinatorPort}`;
  collectionPath = `${adapterOrigin}/v1/payments/licence-fees/collections`;
  evidence.transport = { postgres: 'TLS with trusted CA', services: 'synthetic numeric-loopback HTTP' };
  evidence.source = await sourceSnapshot(repository, root);
  evidence.build = { ...JSON.parse(await readFile(options['build-record'], 'utf8')), kind: 'operator-supplied-attestation' };
  assert(evidence.build.source?.head && evidence.build.source?.patchSha256 && evidence.build.command?.length && evidence.build.toolchain,
    'build attestation requires source, command and toolchain facts');
  evidence.binaries = {};
  for (const name of ['adapter', 'adapterctl', 'coordinator', 'coordinatorctl']) {
    evidence.binaries[name] = hash(await readFile(join(binaries, name)));
    assert.equal(evidence.build.binaries[name].sha256, evidence.binaries[name], 'build record must describe the actual executable');
    assert(Array.isArray(evidence.build.binaries[name].features) && evidence.build.binaries[name].profile,
      'build attestation requires enabled features and profile facts');
  }
  evidence.fixtureBinaries = fixture.binaryProvenance;
  for (const name of ['breg', 'bregctl']) {
    const binary = fixture.binaryProvenance[name];
    assert.equal(hash(await readFile(binary.path)), binary.sha256, 'BReg handoff binary must retain its recorded identity');
  }
  const imported = command(join(dirname(simulatorBin), 'python'), ['-c', `import hashlib, json, pathlib, platform, payment_simulator
root = pathlib.Path(payment_simulator.__file__).resolve().parent
print(json.dumps({'path':str(root), 'python':platform.python_version(), 'files':[{'path':str(path.relative_to(root)), 'sha256':hashlib.sha256(path.read_bytes()).hexdigest()} for path in sorted(root.rglob('*.py'))]}))`]);
  const packagePrefix = 'tools/payment-simulator/src/payment_simulator/';
  const expectedPackage = evidence.source.files.filter((file) => file.path.startsWith(packagePrefix) && file.path.endsWith('.py'))
    .map((file) => ({ ...file, path: file.path.slice(packagePrefix.length) }));
  assert.deepEqual(imported.files, expectedPackage, 'simulator must import the recorded package content');
  evidence.simulator = { executableSha256: hash(await readFile(simulatorBin)), imported,
    source: evidence.source.files.filter((file) => file.path.startsWith('tools/payment-simulator/')) };
  const adapterDb = await database('adapter'); const coordinatorDb = await database('coordinator');
  evidence.databases = [adapterDb.name, coordinatorDb.name];
  await startSimulator();
  simulatorProxy = await relay(`http://127.0.0.1:${simulatorPort}`); relays.push(simulatorProxy);
  registryProxy = await relay(bregOrigin); relays.push(registryProxy);
  configuration = { apiVersion: 'id.registrystack.org/formats/adapter/payments/v1alpha1', kind: 'AdapterPayments', connections: [{
    id: 'licence-fees', institutionId: 'institution-a', serviceId: 'licence-issuance', allowedClients: ['coordinator-payments', 'direct-service'], requiredScope: 'payments:collect',
    binding: { simulation: true, currency: 'USD', currencyScale: 2, providerCredentialRef: 'secret:file/provider-token', providerCredentialIdentity: 'registry', replayWindowSeconds: 3600,
      provider: { type: 'simulator', connection: { baseUrl: simulatorProxy.url, tenant: 'pilot', biller: 'ministry', billerName: 'Ministry', callbackUrl: 'https://programme.example.test/callback', payerFiBic: 'SIMBANK' } },
      registry: { baseUrl: registryProxy.url, recordType: fixture.recordType, recordRoute: fixture.recordRoute, readProfile: fixture.readProfile,
        bindProfile: fixture.bind.profile, receiptProfile: fixture.receipt.profile, bindAction: fixture.bind.action, receiptAction: fixture.receipt.action,
        credentialRef: 'secret:file/registry-token', credentialIdentity: 'payment-adapter',
        bindCredential: { credentialRef: 'secret:file/registry-binder-token', credentialIdentity: 'payment-binder' },
        failureReport: { action: fixture.decision.action, profile: fixture.decision.profile,
          credentialRef: 'secret:file/registry-decision-token', credentialIdentity: 'payment-decision-reporter' },
        receiptCredential: { credentialRef: 'secret:file/registry-reporter-token', credentialIdentity: 'payment-reporter' } } },
  }] };
  const originalConfiguration = structuredClone(configuration);
  paymentsPath = join(root, 'payments.yaml'); runtimePath = join(root, 'adapter-runtime.yaml');
  await privateFile(paymentsPath, configuration);
  await privateFile(runtimePath, { apiVersion: 'id.registrystack.org/formats/adapter/runtime/v1alpha1', kind: 'AdapterRuntimeConfig', id: `payment-native-${suffix}`,
    endpoints: [], listener: { bind: `127.0.0.1:${adapterPort}`, tlsTermination: 'loopback-plaintext' }, secretProviders: { file: { root: secrets } },
    database: { runtimeUrlRef: 'secret:file/adapter-runtime', migrationUrlRef: 'secret:file/adapter-migration', caBundleRef: 'secret:file/postgres-ca' },
    oidc: { issuers: { primary: { issuer: issuer.issuer, audience: 'urn:registry:payment-adapter', jwksSource: { type: 'static', documentRef: 'secret:file/jwks' }, allowedClients: ['coordinator-payments', 'direct-service'] } } },
    allowedPrivateCidrs: ['127.0.0.0/8'], audit: { hashKeyRef: 'secret:file/audit-key', destination: 'stdout' } });
  await startAdapter(); check('PostgreSQL TLS startup grants the split runtime role its payment privileges');

  const bill = await createBill('recovery');
  await issue(bill, 'absent-receipt', 'unpaid-issue', [412]);
  await collect(bill, 'extra-facts', [422], paymentToken, { amount: 1, paid: true });
  const positionalIntent = [bill.billId, bill.billVersion];
  await exchange('POST', collectionPath, { token: paymentToken, body: positionalIntent, key: 'wrong-body-shape', expected: [422] });
  await collect(bill, 'missing-scope', [403], issuer.token('payment-coordinator', 'urn:registry:payment-adapter', 'other.scope'));
  await collect(bill, 'citizen', [401], null);
  await exchange('POST', collectionPath, { body: positionalIntent, key: 'unauthenticated', expected: [401] });
  assert.equal(ledger().requestCount, 0); check('unpaid issuance, invalid request bodies and unauthorized callers refused');

  registryProxy.drop(`/v1/actions/${fixture.bind.action}`);
  await collect(bill, 'original', [503]); assert.equal(ledger().requestCount, 0);
  await restartAdapter(); simulatorProxy.drop('/rtpRequest');
  assert.equal((await collect(bill, 'original', [503])).body.code, 'adapter.payment.outcome-unknown');
  const bound = await readBill(bill);
  const binding = collectionBinding(bill, bound);
  assert.deepEqual((await observe(binding.collectionId)).body, { ...binding, state: 'unknown', money: fee });
  await assertReserved(bill, bound, 'unknown');
  assert(isDeepStrictEqual(ledger(), { requestCount: 1, payments: [] }), 'unexpected provider effect while unknown');
  const beforeLookup = simulatorProxy.records.length;
  await exchange('POST', `${collectionPath}/receipt`, { token: paymentToken, body: intent(bill), key: 'original', expected: [404] });
  assert.equal(simulatorProxy.records.length, beforeLookup);
  await simulator.stop(); await startSimulator();
  const originalBinding = structuredClone(configuration.connections[0].binding);
  Object.assign(configuration.connections[0].binding.provider.connection, { baseUrl: 'http://127.0.0.1:9/', tenant: 'changed-tenant', biller: 'changed-biller' });
  configuration.connections[0].binding.providerCredentialRef = 'secret:file/changed-provider-token';
  configuration.connections[0].binding.providerCredentialIdentity = 'changed-producer';
  await privateFile(paymentsPath, configuration); await restartAdapter();
  const accepted = (await collect(bill, 'original')).body;
  assert.deepEqual(accepted, binding);
  assert.deepEqual((await collect(bill, 'another-workflow-key')).body, accepted);
  assert.equal(ledger().requestCount, 1);
  const sends = simulatorProxy.records.filter((record) => record.path === '/rtpRequest');
  assert.equal(sends.length, 2); assert.equal(sends[0].bodyHash, sends[1].bodyHash);
  assert(sends.every((record) => record.tenant === 'pilot' && record.biller === 'ministry'));
  check('lost bind/provider responses recover across restarts under original command and binding');

  await observe(accepted.collectionId, [404], issuer.token('another-subject', 'urn:registry:payment-adapter', 'payments:collect'));
  await observe(accepted.collectionId, [403], issuer.token('payment-coordinator', 'urn:registry:payment-adapter', 'other.scope'));
  await collect({ ...bill, billVersion: 2 }, 'original', [409]);
  simControl(['advance', '--steps', '1']);
  assert.deepEqual((await observe(accepted.collectionId)).body, { ...accepted, state: 'pending', money: fee });
  assert.deepEqual((await collect(bill, 'pending-retry')).body, accepted);
  const directCheckout = `${collectionPath}/${accepted.collectionId}/checkout`;
  const noninteractive = await exchange('POST', directCheckout, { token: paymentToken, body: intent(bill) });
  assert(!('destination' in noninteractive.body));
  await exchange('POST', directCheckout, { token: paymentToken, body: { ...intent(bill), returnUrl }, expected: [422] });
  await assertReserved(bill, bound, 'too-early');
  assert(isDeepStrictEqual(ledger(), { requestCount: 1, payments: [] }), 'unexpected provider effect while pending');
  check('read isolation, changed-key-body refusal and COM/PENDING never release the bill');
  simControl(['advance', '--steps', '1']); simulatorProxy.corrupt(true);
  await observe(accepted.collectionId, [502]);
  assert.deepEqual((await collect(bill, 'invalid-observation-retry')).body, accepted);
  await assertReserved(bill, bound, 'corrupt-observation');
  simulatorProxy.corrupt(false);
  const paid = (await observe(accepted.collectionId)).body;
  const settledLedger = ledger();
  assert.equal(settledLedger.requestCount, 1); assert.equal(settledLedger.payments.length, 1);
  const [payment] = settledLedger.payments;
  assert.equal(payment.amount, 25); assert.equal(payment.currency, fee.currency);
  assert.match(payment.PaymentReferenceID, /^SIM-.+/);
  assert.deepEqual(paid, { ...accepted, state: 'confirmed', money: fee, providerReference: payment.PaymentReferenceID });
  registryProxy.drop(`/v1/actions/${fixture.receipt.action}`);
  assert.equal((await report(accepted.collectionId, 'receipt', [503])).body.code, 'adapter.payment.outcome-unknown');
  // Read the committed receipt independently before Adapter can recover the lost acknowledgement.
  const committed = await readBill(bill);
  assert(committed.paymentReceiptId); assert.match(committed.receiptDigest, /^[a-f0-9]{64}$/);
  assert(isDeepStrictEqual(committed, { ...bound, paymentState: 'paid', providerReference: payment.PaymentReferenceID,
    paymentReceiptId: committed.paymentReceiptId, receiptDigest: committed.receiptDigest }), 'receipt did not preserve the bound bill');
  await restartAdapter();
  const receipt = (await report(accepted.collectionId, 'receipt')).body;
  assert.deepEqual(receipt, { ...accepted, money: fee, providerReference: payment.PaymentReferenceID, receiptId: committed.paymentReceiptId });
  assert.deepEqual((await report(accepted.collectionId, 'new-receipt-key')).body, receipt);
  assert(isDeepStrictEqual(await readBill(bill), committed), 'receipt recovery changed the paid bill');
  await issue(bill, receipt.receiptId, 'issue-once');
  await restartAdapter();
  assert.deepEqual((await collect(bill, 'after-issue')).body, accepted);
  assert.deepEqual((await observe(accepted.collectionId)).body, paid);
  assert.deepEqual((await report(accepted.collectionId, 'receipt')).body, receipt);
  const duplicate = await issue({ ...bill, issuanceId: randomUUID() }, receipt.receiptId, 'issue-twice', [412]);
  assert.equal(duplicate.body.code, 'action.guard-failed');
  const issued = await readBill(bill, fixture.issue.profile, serviceToken);
  assert.equal(issued.paymentState, 'issued'); assert.equal(issued.requestId, bill.requestId);
  assert.equal(issued.issuanceId, bill.issuanceId); assert.equal(issued.paymentReceiptId, receipt.receiptId);
  assert(isDeepStrictEqual(await readBill(bill), { ...committed, paymentState: 'issued' }), 'issuance changed receipt facts');
  assert.equal(receiptActions(), 1); assert.equal(providerRequests(), 2);
  assert(isDeepStrictEqual(ledger(), settledLedger), 'payment changed after receipt or issuance replay');
  await exchange('POST', bregOrigin + fixture.receipt.path, { token: readOnlyToken, body: { input: {} }, key: 'unauthorized-report', expected: [403] });
  check('exact-money correlation and lost receipt acknowledgement recover one receipt and one issuance');
  const callers = (action) => new Set(registryProxy.records.filter((record) => record.path === `/v1/actions/${action}`).map((record) => record.bearer));
  function assertBindingAndReceiptCallers() {
    assert.deepEqual(callers(fixture.bind.action), new Set([hash(`Bearer ${binderToken}`)]));
    assert.deepEqual(callers(fixture.receipt.action), new Set([hash(`Bearer ${reporterToken}`)]));
  }
  assertBindingAndReceiptCallers();
  check('every bind runs as the binder client and every receipt as the reporter client');

  configuration.connections[0].binding = structuredClone(originalBinding);
  configuration.connections[0].binding.provider.connection.returnUrl = returnUrl;
  await privateFile(paymentsPath, configuration); await restartAdapter();
  coordinatorProxy = await relay(adapterOrigin); relays.push(coordinatorProxy);
  const packagePath = join(root, 'coordinator-package');
  const packaged = ctl(['package', join(repository, 'products/coordinator/examples/payment-collections'), '--output', packagePath]);
  const coordinatorRuntime = join(root, 'coordinator-runtime.yaml');
  await privateFile(coordinatorRuntime, { apiVersion: 'id.registrystack.org/formats/coordinator/runtime/v1', kind: 'CoordinatorRuntimeConfig',
    secretProviders: { file: { root: secrets } }, database: { runtimeUrlRef: 'secret:file/coordinator-runtime', migrationUrlRef: 'secret:file/coordinator-migration', caBundleRef: 'secret:file/postgres-ca' },
    namespace: 'coordinator_payment_native', connections: { 'licence-fees': { type: 'payments', baseUrl: coordinatorProxy.url, paymentConnection: 'licence-fees', resultCheckSeconds: 60,
      checkoutBaseUrl: simulatorProxy.url,
      authorization: { tokenEndpoint: `${issuer.origin}/token`, clientAssertionAudience: issuer.issuer, clientId: 'coordinator-payments', signingKeyRef: 'secret:file/coordinator-payments-jwk', resource: 'urn:registry:payment-adapter', scopes: ['payments:collect'] } } },
    deployment: { databaseId: `coordinator-payment-${suffix}`, runtimeRole: coordinatorDb.runtime,
      operatorProfiles: [], recoveryProfiles: [],
      workflows: { 'payment-collections': { package: { root: packagePath, expectedDigest: packaged.packageDigest },
        startingProfiles: ['licence-service'], operatorProfiles: ['payment-operator'], recoveryProfiles: ['payment-operator'] } },
      listener: { bind: `127.0.0.1:${coordinatorPort}`, tlsTermination: 'development-loopback' },
      authentication: { issuers: { main: {
        issuer: issuer.issuer, audience: 'urn:example:coordinator', scopeClaim: 'scope',
        jwksSource: { type: 'static', documentRef: 'secret:file/jwks' }, allowedClients: 'from-access-profiles' } },
        accessProfiles: { 'licence-service': { actsAs: 'requester', requesterClients: ['licence-service'], subjects: ['licence-service', 'other-service'], requiredScopes: ['coordinator:start'] },
          'payment-operator': { actsAs: 'operator', requesterClients: ['payment-operator'], subjects: ['payment-operator'], requiredScopes: ['coordinator:operate'] } } },
      auditFile: join(root, 'coordinator-audit.jsonl'), auditKeyRef: 'secret:file/audit-key', activeStateKey: 1, stateKeys: { '1': { keyRef: 'secret:file/state-key' } }, admissionKeyRef: 'secret:file/admission-key' } });
  ctl(['--runtime-config', coordinatorRuntime, 'check', '--deny-warnings']);
  ctl(['--runtime-config', coordinatorRuntime, 'plan']);
  const applied = ctl(['--runtime-config', coordinatorRuntime, 'apply', '--operator-reference', 'OPS-TEST-1']); assert.equal(applied.activation.roleMode, 'split');
  coordinator = start(join(binaries, 'coordinator'), ['--runtime-config', coordinatorRuntime, '--posture', 'development'], join(root, 'coordinator.log')); handles.push(coordinator);
  await ready(`${coordinatorOrigin}/health`, coordinator);
  const caller = issuer.token('licence-service', 'urn:example:coordinator', 'coordinator:start', 'licence-service');
  const operator = issuer.token('payment-operator', 'urn:example:coordinator', 'coordinator:operate', 'payment-operator');
  const contract = (await exchange('GET', `${coordinatorOrigin}/v1/workflows/payment-collections`, { token: caller })).body;
  const workflowBill = await createBill('workflow');
  const priorRequests = providerRequests();
  const priorReceipts = receiptActions();
  const priorReferences = new Set(ledger().payments.map((entry) => entry.PaymentReferenceID));
  coordinatorProxy.drop('/v1/payments/licence-fees/collections');
  const run = (await exchange('POST', `${coordinatorOrigin}/v1/runs`, { token: caller, key: `run-${suffix}`,
    body: { workflow: 'payment-collections', workflowRevision: contract.workflowRevision, input: intent(workflowBill) } })).body;
  async function untilPaused({ finish = false } = {}) {
    const deadline = Date.now() + 150000;
    while (Date.now() < deadline) {
      const status = (await exchange('GET', `${coordinatorOrigin}/v1/runs/${run.runId}`, { token: caller })).body;
      evidence.coordinatorRun = status;
      // A scheduled retry retains attention until the worker proves its outcome.
      if (status.state !== 'running' && (!finish || status.state !== 'attention')) return status;
      await sleep(500);
    }
    throw new Error('native Coordinator did not pause or finish within its acceptance budget');
  }
  const requestHold = await untilPaused();
  evidence.coordinatorRequestHold = requestHold;
  assert.equal(requestHold.state, 'attention'); assert.equal(requestHold.step, 'request-collection');
  assert.equal(requestHold.uncertain, true); assert.equal(ledger().requestCount, 2);
  const checkoutPath = (id) => `${coordinatorOrigin}/v1/runs/${id}/collection-checkout`;
  await exchange('POST', checkoutPath(run.runId), { token: caller, body: intent(workflowBill), expected: [404] });
  // The first completion observation and checkout both take the Adapter's
  // nonblocking attempt lock. Let the real pending observation finish first.
  const workflowBinding = collectionBinding(workflowBill, await readBill(workflowBill));
  await Promise.all([
    coordinatorProxy.waitForCollectionRead(`/v1/payments/licence-fees/collections/${workflowBinding.collectionId}`,
      { ...workflowBinding, state: 'pending', money: fee }),
    exchange('POST', `${coordinatorOrigin}/v1/runs/${run.runId}/reconcile`, { token: operator,
      body: { reasonCode: 'response-lost', operatorReference: 'native-payment-response-loss' } }),
  ]);
  assert.equal(coordinatorProxy.records.filter((record) => record.path === '/v1/payments/licence-fees/collections').length, 1);
  assert.equal(ledger().requestCount, 2);
  const application = { citizen: 'payer', representatives: new Set(['delegate']), bill: workflowBill, runId: run.runId };
  async function checkout(id, body) {
    const response = await exchange('POST', checkoutPath(id), { token: caller, body });
    return response.body;
  }
  await exchange('POST', checkoutPath(run.runId), { token: operator, body: intent(workflowBill), expected: [403] });
  const otherRequester = issuer.token('other-service', 'urn:example:coordinator', 'coordinator:start', 'licence-service');
  await exchange('POST', checkoutPath(run.runId), { token: otherRequester, body: intent(workflowBill), expected: [404] });
  await exchange('POST', checkoutPath(run.runId), { token: caller, body: intent(bill), expected: [404] });
  await exchange('POST', checkoutPath(run.runId), { token: caller, body: { ...intent(workflowBill), destination: returnUrl }, expected: [400] });
  assert(!coordinatorProxy.records.some((record) => record.path.endsWith('/checkout')));
  const first = await portalCheckout(application, 'payer', intent(workflowBill), checkout);
  await visit(first.destination);
  await exchange('POST', `${collectionPath}/${first.collectionId}/checkout`, { token: paymentToken, body: intent(workflowBill), expected: [404] });
  assert.equal((await collect(workflowBill, 'direct-cannot-recover', [404])).body.code, 'adapter.payment.not-found');
  const pending = await exchange('GET', `${coordinatorOrigin}/v1/runs/${run.runId}`, { token: caller });
  assert(!JSON.stringify(pending.body).includes('/pay/'));
  assert.equal((await readBill(workflowBill)).paymentState, 'attempt-bound');
  assert.equal(ledger().payments.length, 1);
  // Changing the active provider cannot replace the original attempt's page.
  configuration.connections[0].binding = structuredClone(originalBinding);
  configuration.connections[0].binding.provider.connection.baseUrl = 'http://127.0.0.1:9/';
  await privateFile(paymentsPath, configuration); await restartAdapter();
  const resumed = await portalCheckout(application, 'delegate', intent(workflowBill), checkout);
  assert(first.destination === resumed.destination && first.collectionId === resumed.collectionId, 'checkout changed');
  const token = await visit(resumed.destination);
  coordinatorProxy.drop(`/v1/payments/licence-fees/collections/${resumed.collectionId}/record-receipt`);
  const paidPage = await decide(resumed.destination, token, 'pay');
  assert.equal(paidPage.status, 303);
  assert(paidPage.headers.get('location').startsWith(`${returnUrl}?`));
  assert.equal((await decide(resumed.destination, token, 'pay')).status, 200);
  assert.equal(providerRequests(), priorRequests + 1);
  assert.equal(ledger().requestCount, 2); assert.equal(ledger().payments.length, 2);
  check('a current payer and representative reopen one collection and repeated submission has one payment effect');
  const receiptHold = await untilPaused();
  evidence.coordinatorReceiptHold = receiptHold;
  assert.equal(receiptHold.state, 'attention'); assert.equal(receiptHold.step, 'record-receipt'); assert.equal(receiptHold.uncertain, true);
  assert.equal((await readBill(workflowBill)).paymentState, 'paid');
  assert.equal(receiptActions(), priorReceipts + 1);
  await exchange('POST', `${coordinatorOrigin}/v1/runs/${run.runId}/retry-same`, { token: operator, body: { reasonCode: 'response-lost', operatorReference: 'native-receipt-response-loss' } });
  const settled = await untilPaused({ finish: true });
  assert(settled && settled.outcome === 'receipt-recorded', 'native Coordinator did not reach the receipt outcome');
  assert.equal(receiptActions(), priorReceipts + 1);
  const receiptSends = coordinatorProxy.records.filter((record) => record.path.endsWith('/record-receipt'));
  assert.equal(receiptSends.length, 2); assert.equal(receiptSends[0].key, receiptSends[1].key);
  assert.equal(receiptSends[0].bodyHash, receiptSends[1].bodyHash);
  assert.equal(settled.output.billId, workflowBill.billId); assert.equal(settled.output.simulation, true);
  const paidBill = await readBill(workflowBill);
  const added = ledger().payments.filter((entry) => !priorReferences.has(entry.PaymentReferenceID));
  assert.equal(added.length, 1);
  assert.equal(settled.output.billVersion, workflowBill.billVersion);
  assert.equal(settled.output.bindingRevision, paidBill.providerBindingRevision);
  assert.equal(settled.output.collectionId, paidBill.paymentAttemptId);
  assert.equal(settled.output.receiptId, paidBill.paymentReceiptId);
  assert.equal(settled.output.providerReference, paidBill.providerReference);
  assert.equal(settled.output.providerReference, added[0].PaymentReferenceID);
  assert.deepEqual(settled.output.money, { currency: added[0].currency, scale: 2, value: added[0].amount.toFixed(2) });
  assert.equal(settled.output.collectionId, resumed.collectionId);
  await exchange('POST', checkoutPath(run.runId), { token: caller, body: intent(workflowBill), expected: [404] });
  assert(!(await readFile(join(root, 'coordinator-audit.jsonl'), 'utf8')).includes(resumed.destination));
  assert(issuer.grants > 0); assert.equal(ledger().payments.length, 2);
  await issue(workflowBill, settled.output.receiptId, 'workflow-issue');
  check('native Coordinator request reconciliation, named completion, exact receipt retry and BReg issuance');

  configuration.connections[0].binding = structuredClone(originalBinding);
  configuration.connections[0].binding.provider.connection.returnUrl = returnUrl;
  await privateFile(paymentsPath, configuration); await restartAdapter();
  simControl(['payer-outcome', '--address', '+99123456789', '--outcome', 'expired']);
  const staleBill = await createBill('expired-checkout');
  const stale = (await collect(staleBill, 'expired-checkout')).body;
  const staleRead = await exchange('POST', `${collectionPath}/${stale.collectionId}/checkout`, { token: paymentToken, body: intent(staleBill) });
  assert(!('destination' in staleRead.body));
  assert.equal((await observe(stale.collectionId)).body.failureReason, 'request-expired');
  assert.deepEqual((await collect(staleBill, 'expired-retry')).body, stale);
  await assertReserved(staleBill, await readBill(staleBill), 'expired-report');
  assert.equal(ledger().payments.length, 2);
  check('provider expiry releases no checkout or receipt');
  simControl(['payer-outcome', '--address', '+99123456789', '--remove']);
  const beforeTimeout = ledger();
  const beforeTimeoutRequests = providerRequests();
  const timeoutBill = await createBill('open-timeout');
  const timeoutCollection = (await collect(timeoutBill, 'open-timeout')).body;
  const reopen = async () => (await exchange('POST', `${collectionPath}/${timeoutCollection.collectionId}/checkout`,
    { token: paymentToken, body: intent(timeoutBill) })).body;
  const opened = await reopen();
  const savedForm = await visit(opened.destination);
  // Age the only held request in this run's private simulator. Its real
  // status read and page submission must both enforce the original deadline.
  command('python3', ['-c', `
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    changed = db.execute("UPDATE collection_requests SET last_update=last_update-1800 "
                         "WHERE stage=0 AND transfer_id IN (SELECT transfer_id FROM collection_hosted WHERE hold=1)")
    if changed.rowcount != 1:
        raise RuntimeError("expected one open checkout")
`, simDatabase], { json: false });
  assert(!('destination' in await reopen()), 'an overdue checkout must no longer be offered');
  const late = await decide(opened.destination, savedForm, 'pay');
  assert.equal(late.status, 200);
  assert(!(await late.text()).includes('<form'));
  assert.equal((await observe(timeoutCollection.collectionId)).body.failureReason, 'request-expired');
  assert.deepEqual((await collect(timeoutBill, 'timeout-retry')).body, timeoutCollection);
  await assertReserved(timeoutBill, await readBill(timeoutBill), 'open-timeout-report');
  assert.equal((await readBill(timeoutBill)).paymentState, 'attempt-bound');
  assert.equal(receiptActions(), priorReceipts + 1);
  assert.equal(providerRequests(), beforeTimeoutRequests + 1);
  assert.equal(ledger().requestCount, beforeTimeout.requestCount + 1);
  assert.equal(ledger().payments.length, beforeTimeout.payments.length);
  check('a saved form and the owner read expire together without a payment or receipt');

  const decisionPath = `/v1/actions/${fixture.decision.action}`;
  const decisionActions = () => registryProxy.records.filter((record) => record.path === decisionPath).length;
  assert.equal(decisionActions(), 0, 'pending, uncertain or expired attempts must never report a decision');
  // A fresh command key cannot replace a failed attempt on the same application.
  async function failVersion(applicationBill, decision, keyPrefix) {
    const [reason, label] = decision === 'cancel' ? ['payer-cancelled', 'Cancelled'] : ['payer-rejected', 'Declined'];
    const before = ledger(); const requests = providerRequests(); const reports = receiptActions();
    const priorDecisions = decisionActions();
    const original = (await collect(applicationBill, keyPrefix)).body;
    const reserved = await readBill(applicationBill);
    assert.deepEqual(original, collectionBinding(applicationBill, reserved));
    const id = original.collectionId;
    const readCheckout = async () => (await exchange('POST', `${collectionPath}/${id}/checkout`,
      { token: paymentToken, body: intent(applicationBill) })).body;
    const { destination } = await readCheckout();
    const form = await visit(destination);
    assert.deepEqual((await observe(id)).body, { ...original, state: 'pending', money: fee });
    const result = await decide(destination, form, decision);
    assert.equal(result.status, 303);
    assert(result.headers.get('location').startsWith(`${returnUrl}?`));
    await collect(applicationBill, `${keyPrefix}-browser-input`, [422], paymentToken, { payerDecision: reason });
    assert.deepEqual((await collect(applicationBill, `${keyPrefix}-browser-return`)).body, original);
    await denySuccessor(applicationBill, `${keyPrefix}-browser-only`);
    const failure = (await observe(id)).body;
    assert.deepEqual(failure, { ...original, state: 'failed', money: fee, failureReason: reason });
    await assertReserved(applicationBill, reserved, keyPrefix);
    assert.equal(decisionActions(), priorDecisions);
    registryProxy.drop(decisionPath);
    assert.equal((await collect(applicationBill, keyPrefix, [503])).body.code, 'adapter.payment.outcome-unknown');
    const retained = { ...reserved, payerDecision: reason };
    assert(isDeepStrictEqual(await readBill(applicationBill), retained), 'decision changed the original reservation');

    await simulator.stop(); await startSimulator(); await restartAdapter();
    // A competing request can lose the Adapter's nonblocking attempt lock.
    const keys = [`${keyPrefix}-a`, `${keyPrefix}-b`];
    const retries = await Promise.all(keys.map((key) => collect(applicationBill, key, [202, 503])));
    assert(retries.some(({ status }) => status === 202));
    for (const { status, body } of retries) {
      if (status === 503) assert.equal(body.code, 'adapter.payment.unavailable');
      else assert.deepEqual(body, original);
    }
    for (const key of [keyPrefix, ...keys]) assert.deepEqual((await collect(applicationBill, key)).body, original);
    assert(!('destination' in await readCheckout()));
    const replay = await decide(destination, form, 'pay');
    assert.equal(replay.status, 200);
    const page = await replay.text();
    assert(page.includes(label) && !page.includes('<form'), 'the simulator must retain the original payer decision');
    assert.deepEqual((await observe(id)).body, failure);
    await assertReserved(applicationBill, retained, `${keyPrefix}-replay`);
    assert.equal(providerRequests(), requests + 1); assert.equal(receiptActions(), reports);
    assert(isDeepStrictEqual(ledger(), { requestCount: before.requestCount + 1, payments: before.payments }),
      'payer decision must retain just the original provider request without payment');
    await assertFailureFinal(applicationBill, retained, keyPrefix, committed);
    const next = await authorizeSuccessor(applicationBill, keyPrefix, reason);
    assert.equal(decisionActions(), priorDecisions + 1);
    return { next, replay: async () => {
      assert.deepEqual((await collect(applicationBill, keyPrefix)).body, original);
      assert.deepEqual((await observe(id)).body, failure);
      await assertReserved(applicationBill, retained, `${keyPrefix}-after-success`);
      assert.equal((await billingView(applicationBill)).successorBillId, next.billId);
      await denySuccessor(applicationBill, `${keyPrefix}-old-version`);
    } };
  }
  for (const [name, choices, success] of [
    ['cancel', ['cancel'], 'payer cancellation retains the failed bill and version 2 settles and issues once'],
    ['decline', ['decline'], 'payer decline retains the failed bill and version 2 settles and issues once'],
    ['chain', ['cancel', 'decline'], 'cancellation then decline retain both failed bills and version 3 settles and issues once'],
  ]) {
    const before = ledger(); const requests = providerRequests(); const reports = receiptActions();
    const priorDecisions = decisionActions();
    let current = await createBill(name);
    const history = [];
    for (const choice of choices) {
      const version = await failVersion(current, choice, `${name}-v${current.billVersion}`);
      history.push(version.replay);
      current = version.next;
    }
    assert.equal(current.billVersion, choices.length + 1);
    const paidLedger = await paySuccessor(current, name, before, requests, reports);
    for (const replay of history) await replay();
    assert.equal(decisionActions(), priorDecisions + choices.length);
    assert.deepEqual(callers(fixture.decision.action), new Set([hash(`Bearer ${decisionToken}`)]));
    assert.equal(receiptActions(), reports + 1); assert.equal(providerRequests(), requests + choices.length + 1);
    assert(isDeepStrictEqual(ledger(), paidLedger), 'old replay changed the payment ledger');
    assertBindingAndReceiptCallers();
    check(success);
  }

  configuration.connections[0].binding = originalBinding;
  await privateFile(paymentsPath, configuration); await restartAdapter();
  simControl(['collection-scenario', '--outcome', 'failed']);
  const declined = await createBill('declined'); const failed = (await collect(declined, 'declined')).body;
  simControl(['advance', '--steps', '2']); assert.equal((await observe(failed.collectionId)).body.state, 'failed');
  const count = ledger().requestCount;
  await restartAdapter(); assert.deepEqual((await collect(declined, 'after-decline')).body, failed);
  assert.equal(ledger().requestCount, count); await report(failed.collectionId, 'declined-report', [409]);
  assert.equal((await readBill(declined)).paymentState, 'attempt-bound');
  check('definitive failure permanently reserves its bill across restart and new command keys');

  configuration.connections[0].binding.replayWindowSeconds = 1;
  await privateFile(paymentsPath, configuration); await restartAdapter();
  const expired = await createBill('expired-recovery');
  simulatorProxy.drop('/rtpRequest'); await collect(expired, 'expired-recovery', [503]);
  const beforeHold = ledger(); const heldRequests = providerRequests();
  const heldBill = await readBill(expired);
  const heldBinding = collectionBinding(expired, heldBill);
  await sleep(1100);
  configuration.connections[0].binding.replayWindowSeconds = 86400;
  await privateFile(paymentsPath, configuration); await restartAdapter();
  const held = await collect(expired, 'fresh-key-after-expiry', [409]);
  assert.equal(held.body.code, 'adapter.payment.recovery-held');
  assert.deepEqual((await observe(heldBinding.collectionId)).body, { ...heldBinding, state: 'unknown', money: fee });
  await assertReserved(expired, heldBill, 'held-report');
  assert.equal(providerRequests(), heldRequests);
  assert(isDeepStrictEqual(ledger(), beforeHold), 'a held retry changed the provider ledger');
  check('expired original replay window stays held after restart, config extension and a new command key');
  await independentStores(originalConfiguration);
  evidence.provider = ledger(); evidence.providerCommands = simulatorProxy.records;
  evidence.registryCommands = registryProxy.records; evidence.coordinatorRun = settled;
  evidence.coordinatorCommands = coordinatorProxy.records;
  evidence.registryPackage = { digest: fixture.packageDigest, schemaFingerprint: fixture.schemaFingerprint };
} finally {
  if (simulatorProxy) evidence.providerCommands = simulatorProxy.records;
  if (registryProxy) evidence.registryCommands = registryProxy.records;
  if (coordinatorProxy) evidence.coordinatorCommands = coordinatorProxy.records;
  const stopped = await Promise.allSettled(handles.reverse().map((handle) => handle.stop()));
  const closed = await Promise.allSettled([...relays.reverse().map((proxy) => proxy.close()), ...(issuer ? [issuer.close()] : [])]);
  evidence.shutdown = [...stopped, ...closed].every((result) => result.status === 'fulfilled') ? 'passed' : 'failed';
  await privateFile(join(root, 'progress.json'), evidence);
  assert.equal(evidence.shutdown, 'passed', 'native fixture shutdown failed; inspect owned process logs');
}
evidence.result = 'passed';
await privateFile(join(root, 'acceptance.json'), evidence);
console.log(`Native payment acceptance passed: ${evidence.checks.length} checks. Private evidence: ${join(root, 'acceptance.json')}`);

'use strict';
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const http = require('node:http');
const { test } = require('node:test');
const { BaseRegistryClient, STATISTICS_TOTAL_TABLE } = process.env.BREG_CLIENT_PACKAGE
  ? require(process.env.BREG_CLIENT_PACKAGE).breg : require('..');

const traceparent = '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01';
const traceId = '4bf92f3577b34da6a3ce929d0e0e4736';
const definitionDigest = `sha256:${'b'.repeat(64)}`;

function problem(code, status, detail, extension = {}) {
  const titles = { 404: 'Not Found', 409: 'Conflict', 410: 'Gone', 422: 'Unprocessable Entity', 500: 'Internal Server Error' };
  return JSON.stringify({
    type: `https://id.registrystack.org/problems/registry-breg/${code.replaceAll('.', '/')}`,
    title: titles[status], status, detail, code, traceId, ...extension,
  });
}

test('registry metadata retains statistical datasets without entity authority', async () => {
  const metadata = {
    id: 'fixture-registry', version: '1', metadataVersion: '2',
    revision: `sha256:${'a'.repeat(64)}`, recordTypes: [], operations: [],
  };
  const datasets = [{
    id: 'company-counts', unitType: 'company', periodKind: 'flow',
    granularity: 'month', firstPeriod: '2025-01',
    dimensions: [{ field: 'category', vocabulary: 'company-category', codes: ['Registered', '_U'], codeLabels: { Registered: 'Registered company' } }],
    disclosure: { method: 'minimum-count-and-rounding', contributor: { type: 'each-record' } },
    display: { description: "Registered companies" },
    measures: [{ id: "companies", type: "count", display: { label: "Companies" } }],
    definitionDigest: metadata.revision,
    operations: [
      'list-releases', 'list-release-definitions', 'read-latest-release',
      'read-release-version', 'read-released-series',
    ],
  }];
  const server = http.createServer((request, response) => {
    response.setHeader('content-type', 'application/json');
    response.setHeader('traceparent', traceparent);
    response.setHeader('cache-control', 'no-store');
    response.setHeader('vary', 'authorization, accept');
    response.end(JSON.stringify(metadata));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const client = new BaseRegistryClient({ baseUrl: `http://127.0.0.1:${server.address().port}` });
    assert.equal((await client.registryContract('reader')).statisticalDatasets, null);
    metadata.statisticalDatasets = datasets;
    const contract = await client.registryContract('reader');
    assert.deepEqual(contract.statisticalDatasets, datasets);
    assert.deepEqual(contract.operations, []);
    assert.throws(
      () => contract.selectCreate('records.company.create', 'reader'),
      error => error.kind === 'metadata-selection' && error.code === 'not-found',
    );
    metadata.statisticalDatasets = [];
    assert.deepEqual((await client.registryContract('reader')).statisticalDatasets, []);
    metadata.statisticalDatasets = datasets;
    datasets[0].unexpected = true;
    datasets[0].measures[0].futureDetail = { enabled: true };
    assert.deepEqual((await client.registryContract('reader')).statisticalDatasets, datasets);
    const futureDataset = {
      ...datasets[0], id: 'future-counts', periodKind: 'future-period-kind',
    };
    metadata.statisticalDatasets = [futureDataset, datasets[0]];
    const compatible = await client.registryContract('reader');
    assert.deepEqual(compatible.statisticalDatasets, datasets);
    assert.deepEqual(compatible.operations, []);
    assert.throws(
      () => compatible.selectCreate('records.company.create', 'reader'),
      error => error.kind === 'metadata-selection' && error.code === 'not-found',
    );
    metadata.statisticalDatasets = [
      { ...datasets[0], id: 'malformed-counts', periodKind: true },
      datasets[0],
    ];
    await assert.rejects(client.registryContract('reader'), error => error.kind === 'protocol');
    metadata.statisticalDatasets = [{ ...datasets[0], measures: [] }];
    await assert.rejects(client.registryContract('reader'), error => error.kind === 'protocol');
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});

test('a statistics number that is not whole or not in range is refused before HTTP', async () => {
  const client = new BaseRegistryClient({ baseUrl: 'https://registry.example.invalid' });
  // An integer conversion would read 1.5 as 1, and 2 ** 32 + 1 as 1.
  for (const value of [-1, 1.5, 2 ** 53, NaN, Infinity]) {
    for (const call of [
      () => client.statisticsReleaseVersion('enrolments', '2025-01', value, 'reader', 'json'),
      () => client.statisticsWithdraw('enrolments', '2025-01', value, 'disclosure-risk', 'publisher', 'key'),
    ]) await assert.rejects(call, error => error.kind === 'invalid-request' && /must be a positive safe integer/.test(error.message));
  }
  for (const value of [-1, 1.5, 2 ** 16 + 1, 2 ** 32 + 1, NaN]) {
    await assert.rejects(client.statisticsReleases('enrolments', value), error => (
      error.kind === 'invalid-request' && /limit is invalid/.test(error.message)
    ));
  }
});

test('statistics methods preserve route, representation, status and caller key', async () => {
  const requests = [];
  const server = http.createServer((request, response) => {
    const chunks = [];
    request.on('data', chunk => chunks.push(chunk));
    request.on('end', () => {
      requests.push({
        method: request.method,
        url: request.url,
        accept: request.headers.accept,
        key: request.headers['idempotency-key'],
        body: Buffer.concat(chunks).toString('utf8'),
      });
      const failures = [
        ['/statistics/missing:live', 404, 'resource.not-found', 'The requested resource was not found.', {}],
        ['/statistics/missing:exact', 404, 'resource.not-found', 'The requested resource was not found.', {}],
        ['/statistics/release-refused/', 422, 'statistical-dataset.release-refused', 'The statistical dataset release operation is not eligible.', { refusalCode: 'period-not-ended' }],
        ['/statistics/code-removed-from-list/', 422, 'statistical-dataset.release-refused', 'The statistical dataset release operation is not eligible.', { refusalCode: 'code-removed-from-list' }],
        ['/statistics/period-served-by-earlier-series/', 422, 'statistical-dataset.release-refused', 'The statistical dataset release operation is not eligible.', { refusalCode: 'period-served-by-earlier-series' }],
        ['/statistics/code-outside-period-list/', 422, 'statistical-dataset.release-refused', 'The statistical dataset release operation is not eligible.', { refusalCode: 'code-outside-period-list' }],
        ['/statistics/table-not-published', 404, 'statistics.table-not-published', 'The statistical dataset does not publish this table.', {}],
        ['/statistics/version-conflict/', 409, 'statistical-dataset.version-conflict', 'The statistical dataset computation was superseded or its package changed.', {}],
        ['/statistics/version-withdrawn/', 410, 'statistical-dataset.version-withdrawn', 'The statistical dataset version was withdrawn.', { reasonCode: 'source-data-error' }],
        ['/statistics/dataset-disclosure-canary:live', 500, 'statistical-dataset.domain-violation', 'A statistical dataset contains a code outside its declared domain.', { fieldPath: 'statisticalDatasets[id=dataset-disclosure-canary].dimensions[id=category]' }],
      ];
      const failure = failures.find(([path]) => request.url.includes(path));
      if (failure) {
        const [, status, code, detail, extension] = failure;
        response.statusCode = status;
        response.setHeader('content-type', 'application/problem+json');
        response.setHeader('cache-control', 'no-store');
        response.setHeader('traceparent', traceparent);
        response.end(problem(code, status, detail, extension));
        return;
      }
      response.statusCode = request.method === 'POST' && request.url.endsWith('/versions?accessProfile=publisher') ? 201 : 200;
      response.setHeader('content-type', request.headers.accept === 'text/csv' ? 'text/csv; charset=utf-8' : request.headers.accept);
      response.setHeader('traceparent', traceparent);
      if (!request.url.includes('/cache-control-missing')) {
        response.setHeader('cache-control', request.url.includes('/cache-control-wrong') ? 'private' : 'no-store');
      }
      if (!request.url.includes('/vary-missing')) {
        response.setHeader('vary', request.url.includes('/vary-wrong') ? 'accept' : 'authorization, accept');
      }
      const body = request.headers.accept === 'text/csv'
        ? 'period,periodStart,periodEnd,measure,value,status\r\n'
        : request.url.includes('/releases:definitions')
          ? JSON.stringify({ definitions: [{ definitionDigest, active: true, firstPeriod: '2025-01', lastPeriod: '2025-02', releases: 2, withdrawn: 0 }] })
          : '{"ok":true}';
      const isReleaseListOrDefinitions = request.url.includes('/releases?')
        || request.url.endsWith('/releases')
        || request.url.includes('/releases:definitions');
      if (!request.url.includes('/digest-missing/')
          && (request.method === 'POST' || !isReleaseListOrDefinitions)) {
        const representedBody = request.url.includes('/digest-mismatch/') ? '{"wrong":true}' : body;
        response.setHeader('repr-digest', `sha-256=:${createHash('sha256').update(representedBody).digest('base64')}:`);
      }
      response.end(body);
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const client = new BaseRegistryClient({ baseUrl: `http://127.0.0.1:${server.address().port}` });
    const live = await client.statisticsLive('enrolments', '2025-01', '2025-02', 'analyst', 'json');
    assert.equal(live.mediaType, 'application/json');
    assert.match(live.reprDigest, /^sha-256=:/);
    await client.statisticsLive('enrolments', '2025-01');
    await client.statisticsLive('enrolments', null, '2025-02');
    const exact = await client.statisticsExact('enrolments', '2025-01', '2025-02', 'analyst', 'json');
    assert.equal(exact.mediaType, 'application/json');
    assert.match(exact.reprDigest, /^sha-256=:/);
    await client.statisticsExact('enrolments', '2025-01', '2025-02');
    const tenant = new BaseRegistryClient({ baseUrl: `http://127.0.0.1:${server.address().port}/tenant` });
    await tenant.statisticsReleases('enrolments', 10, 'opaque +/=', 'reader', definitionDigest);
    const definitions = await tenant.statisticsReleaseDefinitions('enrolments', 'reader');
    assert.equal(definitions.reprDigest, undefined);
    assert.equal(JSON.parse(definitions.body.toString('utf8')).definitions[0].definitionDigest, definitionDigest);
    await client.statisticsLatestRelease('enrolments', '2025-01', 'final', 'reader', 'json');
    await client.statisticsReleaseVersion('enrolments', '2025-01', 7, 'reader', 'json');
    await client.statisticsReleaseSeries('enrolments', '2025-01', '2025-02', 'any', 'reader', 'json');
    const publish = await client.statisticsPublish('enrolments', '2025-01', 'final', 'publisher', 'caller-owned-key');
    const withdraw = await client.statisticsWithdraw('enrolments', '2025-01', 7, 'disclosure-risk', 'publisher', 'caller-owned-key');
    assert.match(publish.reprDigest, /^sha-256=:/);
    assert.match(withdraw.reprDigest, /^sha-256=:/);
    assert.equal(requests[0].url, '/v1/statistics/enrolments:live?from=2025-01&to=2025-02&accessProfile=analyst');
    assert.equal(requests[1].url, '/v1/statistics/enrolments:live?from=2025-01');
    assert.equal(requests[2].url, '/v1/statistics/enrolments:live?to=2025-02');
    assert.equal(requests[3].url, '/v1/statistics/enrolments:exact?from=2025-01&to=2025-02&accessProfile=analyst');
    assert.equal(requests[3].accept, 'application/json');
    assert.equal(requests[4].url, '/v1/statistics/enrolments:exact?from=2025-01&to=2025-02');
    assert.equal(requests[4].accept, 'application/json');
    assert.equal(requests[5].url, `/tenant/v1/statistics/enrolments/releases?limit=10&cursor=opaque%20%2B%2F%3D&definitionDigest=${encodeURIComponent(definitionDigest)}&accessProfile=reader`);
    assert.equal(requests[6].url, '/tenant/v1/statistics/enrolments/releases:definitions?accessProfile=reader');
    assert.equal(requests[8].accept, 'application/json');
    assert.equal(requests[10].body, '{"status":"final"}');
    assert.equal(requests[10].key, 'caller-owned-key');
    assert.equal(requests[11].body, '{"reason":"disclosure-risk"}');
    const dryRun = await client.statisticsReleaseDryRun('enrolments', '2025-01', 'provisional', 'publisher');
    assert.equal(dryRun.mediaType, 'application/json');
    assert.equal(requests[12].method, 'POST');
    assert.equal(requests[12].url, '/v1/statistics/enrolments/releases/2025-01/versions:dry-run?accessProfile=publisher');
    assert.equal(requests[12].body, '{"status":"provisional"}');
    assert.equal(requests[12].key, undefined);
    const count = requests.length;
    await assert.rejects(client.statisticsReleaseVersion('enrolments', '2025-01', 0), error => error.kind === 'invalid-request');
    for (const bad of [
      () => client.statisticsExact('Bad Dataset', '2025-01', '2025-02'),
      () => client.statisticsExact('enrolments', '2025-99', '2025-02'),
      () => client.statisticsExact('enrolments', '2025-01', '2025€'),
      () => client.statisticsLive('enrolments', null, null, null, 'csv'),
      () => client.statisticsExact('enrolments', '2025-01', '2025-02', null, 'csv'),
      () => client.statisticsLatestRelease('enrolments', '2025-01', 'any', null, 'csv'),
      () => client.statisticsReleaseVersion('enrolments', '2025-01', 1, null, 'csv'),
      () => client.statisticsReleaseSeries('enrolments', '2025-01', '2025-02', 'any', null, 'csv'),
      () => client.statisticsReleases('enrolments', null, null, null, 'sha256:bad'),
      () => client.statisticsReleaseDefinitions('Bad Dataset'),
    ]) {
      await assert.rejects(bad(), error => error.kind === 'invalid-request');
    }
    assert.throws(() => client.statisticsExact('enrolments', '2025-01'), error => error.kind === 'invalid-request');
    assert.equal(requests.length, count);

    await client.statisticsLive('enrolments', '0001', '9998');
    await client.statisticsLatestRelease('enrolments', '9999-Q3', 'any');
    await client.statisticsReleaseVersion('enrolments', '9999-11', 1);
    await client.statisticsReleaseSeries('enrolments', '2024-02-29', '9999-12-30', 'any');
    const afterCanonicalPeriods = requests.length;
    await assert.rejects(
      client.statisticsPublish('enrolments', '2025-99', 'final', 'publisher', 'invalid-period-key'),
      error => error.kind === 'invalid-request',
    );
    await assert.rejects(
      client.statisticsWithdraw('enrolments', '----', 1, 'source-data-error', 'publisher', 'invalid-period-key'),
      error => error.kind === 'invalid-request',
    );
    for (const bad of [
      () => client.statisticsReleaseDryRun('Bad Dataset', '2025-01', 'final', 'publisher'),
      () => client.statisticsReleaseDryRun('enrolments', '2025-99', 'final', 'publisher'),
      () => client.statisticsReleaseDryRun('enrolments', '2025-01', 'final', 'bad profile'),
      () => client.statisticsReleaseDryRun('enrolments', '2025-01', 'unknown', 'publisher'),
    ]) {
      await assert.rejects(bad(), error => error.kind === 'invalid-request');
    }
    assert.equal(requests.length, afterCanonicalPeriods);

    for (const read of [
      () => client.statisticsLive('cache-control-missing'),
      () => client.statisticsRead({ dataset: 'vary-wrong', operation: 'read-live', table: STATISTICS_TOTAL_TABLE }, 'csv'),
      () => client.statisticsReleases('vary-missing', 10),
      () => client.statisticsReleases('cache-control-wrong', 10),
      () => client.statisticsReleaseDefinitions('cache-control-missing'),
    ]) {
      await assert.rejects(read(), error => error.kind === 'protocol' && error.code === 'cache-policy');
    }

    const maximumCursor = 'c'.repeat(10_978);
    await client.statisticsReleases('d'.repeat(64), 10, maximumCursor, 'p'.repeat(64));
    const afterMaximumCursor = requests.length;
    await assert.rejects(
      client.statisticsReleases('d'.repeat(64), 10, `${maximumCursor}c`, 'p'.repeat(64)),
      error => error.kind === 'invalid-request',
    );
    assert.equal(requests.length, afterMaximumCursor);

    await assert.rejects(
      client.statisticsPublish('digest-missing', '2025-01', 'final', 'publisher', 'digest-missing-key'),
      error => error.kind === 'protocol' && error.code === 'representation-digest',
    );
    await assert.rejects(
      client.statisticsReleaseDryRun('digest-missing', '2025-01', 'final', 'publisher'),
      error => error.kind === 'protocol' && error.code === 'representation-digest',
    );
    await assert.rejects(
      client.statisticsReleaseDryRun('digest-mismatch', '2025-01', 'final', 'publisher'),
      error => error.kind === 'protocol' && error.code === 'representation-digest',
    );
    await assert.rejects(
      client.statisticsWithdraw('digest-mismatch', '2025-01', 7, 'source-data-error', 'publisher', 'digest-mismatch-key'),
      error => error.kind === 'protocol' && error.code === 'representation-digest',
    );

    await assert.rejects(
      client.statisticsExact('missing', '2025-01', '2025-02'),
      error => error.kind === 'not-found' && error.code === 'resource.not-found',
    );
    await assert.rejects(client.statisticsLive('missing'), error => error.kind === 'not-found' && error.code === 'resource.not-found');
    await assert.rejects(
      client.statisticsPublish('release-refused', '2025-01', 'final', 'publisher', 'refusal-key'),
      error => error.code === 'statistical-dataset.release-refused' && error.refusalCode === 'period-not-ended',
    );
    await assert.rejects(
      client.statisticsReleaseDryRun('release-refused', '2025-01', 'final', 'publisher'),
      error => error.code === 'statistical-dataset.release-refused' && error.refusalCode === 'period-not-ended',
    );
    for (const code of ['code-removed-from-list', 'period-served-by-earlier-series', 'code-outside-period-list']) {
      await assert.rejects(
        client.statisticsPublish(code, '2025-01', 'final', 'publisher', `key-${code}`),
        error => error.code === 'statistical-dataset.release-refused' && error.refusalCode === code,
      );
      await assert.rejects(
        client.statisticsReleaseDryRun(code, '2025-01', 'final', 'publisher'),
        error => error.code === 'statistical-dataset.release-refused' && error.refusalCode === code,
      );
    }
    await assert.rejects(
      client.statisticsRead({ dataset: 'table-not-published', operation: 'read-live', table: 'missing-dim' }),
      error => error.kind === 'problem' && error.status === 404 && error.code === 'statistics.table-not-published',
    );
    await assert.rejects(
      client.statisticsPublish('version-conflict', '2025-01', 'final', 'publisher', 'conflict-key'),
      error => error.code === 'statistical-dataset.version-conflict',
    );
    await assert.rejects(
      client.statisticsReleaseVersion('version-withdrawn', '2025-01', 7, 'reader'),
      error => error.code === 'statistical-dataset.version-withdrawn'
        && error.reasonCode === 'source-data-error' && error.refusalCode === undefined,
    );
    await assert.rejects(
      client.statisticsLive('dataset-disclosure-canary', null, null, 'reader'),
      error => error.code === 'statistical-dataset.domain-violation'
        && error.fieldPath === 'statisticalDatasets[id=dataset-disclosure-canary].dimensions[id=category]'
        && Object.prototype.propertyIsEnumerable.call(error, 'fieldPath') === false
        && String(error).includes('dataset-disclosure-canary') === false
        && JSON.stringify(error).includes('dataset-disclosure-canary') === false,
    );
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});

test('statistics reads send their cell selection and batch the reads once', async () => {
  const requests = [];
  const server = http.createServer((request, response) => {
    const chunks = [];
    request.on('data', chunk => chunks.push(chunk));
    request.on('end', () => {
      requests.push({ method: request.method, url: request.url, accept: request.headers.accept, body: Buffer.concat(chunks).toString('utf8') });
      const body = '{"ok":true}';
      response.statusCode = 200;
      response.setHeader('content-type', 'application/json');
      response.setHeader('traceparent', traceparent);
      response.setHeader('cache-control', 'no-store');
      response.setHeader('vary', 'authorization, accept');
      response.setHeader('repr-digest', `sha-256=:${createHash('sha256').update(body).digest('base64')}:`);
      response.end(body);
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const client = new BaseRegistryClient({ baseUrl: `http://127.0.0.1:${server.address().port}` });
    const read = await client.statisticsRead({
      dataset: 'enrolments', operation: 'read-release-version', period: '2025-01', version: 3,
      accessProfile: 'reader', definitionDigest, table: 'region',
      measure: ['count'], dimension: { region: ['north', '_U'] },
    });
    assert.match(read.reprDigest, /^sha-256=:/);
    assert.equal(requests[0].url, `/v1/statistics/enrolments/releases/2025-01/versions/3?definitionDigest=${encodeURIComponent(definitionDigest)}&table=region&measure=count&dimension.region=north%2C_U&accessProfile=reader`);
    assert.equal(requests[0].accept, 'application/json');
    await client.statisticsBatchRead([
      { dataset: 'enrolments', operation: 'read-live', from: '2025-01', table: STATISTICS_TOTAL_TABLE },
      { dataset: 'arrivals', operation: 'read-latest-release', period: '2025-02', status: 'final', definitionDigest, table: 'region' },
    ]);
    assert.equal(requests[1].method, 'POST');
    assert.equal(requests[1].url, '/v1/statistics:batch-read');
    assert.deepEqual(JSON.parse(requests[1].body), { reads: [
      { dataset: 'enrolments', operation: 'read-live', from: '2025-01', table: '_total' },
      { dataset: 'arrivals', operation: 'read-latest-release', definitionDigest, status: 'final', period: '2025-02', table: 'region' },
    ] });
    const count = requests.length;
    for (const bad of [
      () => client.statisticsRead({ dataset: 'enrolments', operation: 'read-live', period: '2025-01' }),
      () => client.statisticsRead({ dataset: 'enrolments', operation: 'read-live', table: 'region', dimension: { region: [] } }),
      () => client.statisticsRead({ dataset: 'enrolments', operation: 'read-live', dimension: { region: ['north'] } }),
      () => client.statisticsRead({ dataset: 'enrolments', operation: 'read-live', table: STATISTICS_TOTAL_TABLE, dimension: { region: ['north'] } }),
      () => client.statisticsRead({ dataset: 'enrolments', operation: 'read-live', table: 'region', dimension: { region: ['_T'] } }),
      () => client.statisticsRead({ dataset: 'enrolments', operation: 'read-live' }, 'csv'),
      () => client.statisticsRead({ dataset: 'enrolments', operation: 'read-live', definitionDigest }),
      () => client.statisticsRead({ dataset: 'enrolments', operation: 'read-live', unknown: true }),
      () => client.statisticsRead({ dataset: 'enrolments', operation: 'read-release-version', period: '2025-01', version: 1.5 }),
      () => client.statisticsBatchRead([]),
      () => client.statisticsBatchRead(Array.from({ length: 11 }, () => ({ dataset: 'enrolments', operation: 'read-live' }))),
    ]) {
      await assert.rejects(async () => bad(), error => error.kind === 'invalid-request');
    }
    assert.equal(requests.length, count);
  } finally {
    server.close();
  }
});

test('statisticsRead reads one published table and the _total table as JSON and CSV', async () => {
  const requests = [];
  const server = http.createServer((request, response) => {
    requests.push({ method: request.method, url: request.url, accept: request.headers.accept });
    const body = request.headers.accept === 'text/csv'
      ? 'period,periodStart,periodEnd,measure,value,status\r\n2025-01,2025-01-01,2025-02-01,count,10,rounded\r\n'
      : JSON.stringify({
        format: 'id.registrystack.org/formats/breg/statistics/v2',
        tables: [{ id: request.url.includes('table=_total') ? '_total' : 'region', dimensions: request.url.includes('table=_total') ? [] : ['region'], cells: [] }],
      });
    response.statusCode = 200;
    response.setHeader('content-type', request.headers.accept === 'text/csv' ? 'text/csv; charset=utf-8' : 'application/json');
    response.setHeader('traceparent', traceparent);
    response.setHeader('cache-control', 'no-store');
    response.setHeader('vary', 'authorization, accept');
    response.setHeader('repr-digest', `sha-256=:${createHash('sha256').update(body).digest('base64')}:`);
    response.end(body);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const client = new BaseRegistryClient({ baseUrl: `http://127.0.0.1:${server.address().port}` });
    const byRegion = await client.statisticsRead({
      dataset: 'enrolments', operation: 'read-latest-release', period: '2025-01', table: 'region',
    });
    const grandTotal = await client.statisticsRead({
      dataset: 'enrolments', operation: 'read-latest-release', period: '2025-01', table: STATISTICS_TOTAL_TABLE,
    }, 'csv');
    assert.equal(requests[0].url, '/v1/statistics/enrolments/releases/2025-01?table=region');
    assert.equal(JSON.parse(byRegion.body.toString('utf8')).tables[0].id, 'region');
    assert.equal(requests[1].url, '/v1/statistics/enrolments/releases/2025-01?table=_total');
    assert.equal(requests[1].accept, 'text/csv');
    assert.equal(grandTotal.mediaType, 'text/csv; charset=utf-8');
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});

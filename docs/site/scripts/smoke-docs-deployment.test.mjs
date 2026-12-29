import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

import {
  parseSmokeArgs,
  runSmokeDeployment,
  smokeDocsDeployment,
} from './smoke-docs-deployment.mjs';

const origin = 'https://docs.registrystack.org';
const releasedTag = 'v1.2.3';
const agentRulesRoutes = ['/', '/dev/', '/v/1.2.3/'].flatMap((tree) => [
  `${tree}configure/breg.md`,
  `${tree}configure/run-a-project-with-rstack-dev.md`,
]);

function html(canonical, extra = '') {
  return Buffer.from(
    `<html><head><link rel="canonical" href="${canonical}"></head>` +
      `<body>${extra}</body></html>`,
  );
}

function fixture(overrides = {}) {
  const routes = new Map([
    [
      '/',
      html(
        `${origin}/`,
        '<strong>Released docs.</strong><a href="/v/1.2.3/">Version</a>',
      ),
    ],
    ['/start/evidence-quickstart/', html(`${origin}/start/evidence-quickstart/`)],
    ['/dev/', html(`${origin}/dev/`)],
    ['/v/1.2.3/', html(`${origin}/v/1.2.3/`)],
    ['/pagefind/pagefind.js', Buffer.from('search')],
    ['/pagefind/pagefind-entry.json', Buffer.from('{}')],
    ['/sitemap-index.xml', Buffer.from('<sitemapindex/>')],
    ['/llms.txt', Buffer.from(`# Docs\n\n- [Everything](${origin}/llms-full.txt): all pages\n`)],
    ['/llms-full.txt', Buffer.from('all docs')],
    ...agentRulesRoutes.map((route) => [route, Buffer.from('# Configure')]),
    ['/index.md', Buffer.from('# Docs')],
    ['/dev/llms.txt', Buffer.from('dev docs')],
    ['/dev/index.md', Buffer.from('# Dev docs')],
  ]);
  for (const [path, value] of Object.entries(overrides)) routes.set(path, value);
  return async (pathname) => {
    const body = routes.get(pathname);
    if (!body) return { body: Buffer.alloc(0), location: null, status: 404 };
    return { body, location: null, status: 200 };
  };
}

test('smokes root, deep, development, version, search, and discovery routes', async () => {
  assert.deepEqual(
    await smokeDocsDeployment({ read: fixture(), releasedTag }),
    {
      deepRoute: '/start/evidence-quickstart/',
      releasedTag,
      versionPath: '/v/1.2.3/',
    },
  );
});

test('rejects a root redirect to an old released version', async () => {
  const read = fixture();
  await assert.rejects(
    smokeDocsDeployment({
      read: async (pathname) => pathname === '/'
        ? {
            body: Buffer.from(''),
            location: '/v/1.1.0/',
            status: 302,
          }
        : read(pathname),
      releasedTag,
    }),
    /returned HTTP 302 with Location \/v\/1.1.0\//,
  );
});

test('rejects missing Pagefind and malformed smoke arguments', async () => {
  await assert.rejects(
    smokeDocsDeployment({
      read: fixture({
        '/pagefind/pagefind.js': Buffer.alloc(0),
      }),
      releasedTag,
    }),
    /returned an empty body/,
  );
  assert.throws(
    () => parseSmokeArgs(['--root', 'dist', '--url', origin, '--released-tag', releasedTag]),
    /exactly one/,
  );
});

const pageIndex = Buffer.from(
  `# Docs\n\n- [Home](${origin}/index.md): start\n- [Keys](${origin}/reference/keys.md): look up\n`,
);

test('requires every address in the index of the released root', async () => {
  const overrides = { '/llms.txt': pageIndex, '/v/1.2.3/llms.txt': Buffer.from('index') };
  await assert.rejects(
    smokeDocsDeployment({ read: fixture(overrides), releasedTag }),
    /\/reference\/keys\.md returned HTTP 404/,
  );
  await smokeDocsDeployment({
    read: fixture({ ...overrides, '/reference/keys.md': Buffer.from('# Keys') }),
    releasedTag,
  });
  await assert.rejects(
    smokeDocsDeployment({
      read: fixture({ '/llms.txt': Buffer.from('- [Home](https://example.org/index.md): start') }),
      releasedTag,
    }),
    /example\.org\/index\.md, outside/,
  );
});

test('requires an index of the version once the released root lists its pages', async () => {
  const pages = { '/reference/keys.md': Buffer.from('# Keys') };
  await assert.rejects(
    smokeDocsDeployment({ read: fixture({ ...pages, '/llms.txt': pageIndex }), releasedTag }),
    /\/v\/1\.2\.3\/llms\.txt returned HTTP 404/,
  );
});

test('requires the pages that the AGENTS.md of a registry project names', async () => {
  for (const route of agentRulesRoutes) {
    await assert.rejects(
      smokeDocsDeployment({ read: fixture({ [route]: undefined }), releasedTag }),
      (error) => error.message.startsWith(`${route} returned HTTP 404`),
    );
  }
});

async function delayedDeployment(t, readyOn) {
  const read = fixture();
  let attempts = 0;
  const server = createServer(async (request, response) => {
    const path = request.url;
    if (path === '/v/1.2.3/' && ++attempts < readyOn) {
      response.writeHead(404).end();
      return;
    }
    const { status, body } = await read(path);
    response.writeHead(status).end(body);
  });
  server.listen(0, '127.0.0.1');
  t.after(() => new Promise((close) => server.close(close)));
  await once(server, 'listening');
  return {
    args: ['--url', `http://127.0.0.1:${server.address().port}`, '--released-tag', releasedTag],
    attempts: () => attempts,
  };
}

function testClock() {
  let elapsed = 0;
  const delays = [];
  return {
    delays,
    now: () => elapsed,
    sleep: async (delay) => {
      delays.push(delay);
      elapsed += delay;
    },
  };
}

test('live smoke backs off until the released version becomes available', async (t) => {
  const deployment = await delayedDeployment(t, 9);
  const clock = testClock();
  const result = await runSmokeDeployment(deployment.args, clock);

  assert.equal(deployment.attempts(), 9);
  assert.deepEqual(clock.delays, [5_000, 10_000, 20_000, ...Array(5).fill(30_000)]);
  assert.equal(result.elapsedMs, 185_000);
  assert.equal(result.versionPath, '/v/1.2.3/');
});

test('live smoke stops at the propagation deadline and reports the last failure', async (t) => {
  const deployment = await delayedDeployment(t, Infinity);
  const clock = testClock();
  await assert.rejects(runSmokeDeployment(deployment.args, clock), /\/v\/1\.2\.3\/ returned HTTP 404/);
  assert.equal(clock.now(), 600_000);
  assert.equal(clock.delays.at(-1), 25_000);
  assert.equal(deployment.attempts(), 22);
});

test('live smoke prints the elapsed time to first success', async (t) => {
  const deployment = await delayedDeployment(t, 1);
  const script = fileURLToPath(new URL('./smoke-docs-deployment.mjs', import.meta.url));
  const { stdout } = await promisify(execFile)(process.execPath, [script, ...deployment.args]);
  assert.match(stdout, /First success after [0-9]+\.[0-9] seconds/);
});

test('live smoke aborts a stalled response at the propagation deadline', { timeout: 60_000 }, async (t) => {
  const read = fixture();
  let stalledResponses = 0;
  const server = createServer(async (request, response) => {
    if (request.url === '/v/1.2.3/') {
      stalledResponses += 1;
      response.writeHead(200).write('<html>');
      return;
    }
    const { status, body } = await read(request.url);
    response.writeHead(status).end(body);
  });
  server.listen(0, '127.0.0.1');
  t.after(() => {
    server.closeAllConnections();
    return new Promise((close) => server.close(close));
  });
  await once(server, 'listening');

  const args = ['--url', `http://127.0.0.1:${server.address().port}`, '--released-tag', releasedTag];
  // Keep the real fetch timer and simulate entering the last second of the window.
  const times = [0, 599_000];
  await assert.rejects(runSmokeDeployment(args, {
    now: () => times.shift() ?? 600_000,
    sleep: () => assert.fail('the runner must not wait past the deadline'),
  }), /\/v\/1\.2\.3\/ is missing: .*timeout/i);
  assert.equal(stalledResponses, 1);
});

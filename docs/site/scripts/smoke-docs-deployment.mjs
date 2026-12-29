import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const releaseTagPattern =
  /^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;
const productionOrigin = 'https://docs.registrystack.org';
const propagationWindowMs = 10 * 60_000;
const maxLiveAttemptMs = 30_000;
const maxRetryDelayMs = 30_000;
const parallelRequests = 16;

function canonicalFromHtml(html) {
  return html.match(
    /<link\b(?=[^>]*\brel=["']canonical["'])(?=[^>]*\bhref=["']([^"']+)["'])[^>]*>/i,
  )?.[1];
}

function localPath(root, pathname) {
  const relative = pathname.replace(/^\/+/, '');
  if (pathname.endsWith('/')) return resolve(root, relative, 'index.html');
  return resolve(root, relative);
}

async function localReader(root, pathname) {
  const contents = await readFile(localPath(root, pathname));
  return {
    body: contents,
    status: 200,
    location: null,
  };
}

async function liveReader(origin, pathname, signal, method = 'GET') {
  const response = await fetch(new URL(pathname, origin), {
    method,
    redirect: 'manual',
    signal,
    headers: { 'user-agent': 'registry-docs-deployment-smoke/1' },
  });
  return {
    body: Buffer.from(await response.arrayBuffer()),
    status: response.status,
    location: response.headers.get('location'),
  };
}

async function requireRoute(read, pathname, method = 'GET') {
  let response;
  try {
    response = await read(pathname, method);
  } catch (error) {
    throw new Error(`${pathname} is missing: ${error.message}`);
  }
  if (response.status !== 200) {
    throw new Error(
      `${pathname} returned HTTP ${response.status}` +
        (response.location ? ` with Location ${response.location}` : ''),
    );
  }
  if (method === 'GET' && response.body.length === 0) throw new Error(`${pathname} returned an empty body`);
  return response.body;
}

function indexedRoutes(index) {
  return [...index.matchAll(/^- \[.*?\]\((\S+?)\)/gm)].map(([, address]) => {
    const url = new URL(address);
    if (url.origin !== productionOrigin) throw new Error(`/llms.txt names ${address}, outside ${productionOrigin}`);
    return url.pathname;
  });
}

// One request without a body for each address keeps several hundred of them
// within the time limit of one attempt.
async function requireAll(read, pathnames) {
  const waiting = [...pathnames];
  await Promise.all(Array.from({ length: parallelRequests }, async () => {
    try {
      while (waiting.length > 0) await requireRoute(read, waiting.shift(), 'HEAD');
    } catch (error) {
      waiting.length = 0;
      throw error;
    }
  }));
}

function checkedVersionPath(releasedTag, deepRoute) {
  if (!releaseTagPattern.test(releasedTag ?? '')) {
    throw new Error('released tag must be canonical v<major>.<minor>.<patch> text');
  }
  if (!deepRoute.startsWith('/') || !deepRoute.endsWith('/') || deepRoute === '/') {
    throw new Error('deep route must be an absolute trailing-slash route below root');
  }
  return `/v/${releasedTag.slice(1)}/`;
}

export async function smokeDocsDeployment({
  read,
  releasedTag,
  deepRoute = '/start/evidence-quickstart/',
} = {}) {
  const versionPath = checkedVersionPath(releasedTag, deepRoute);
  const [root, deep, dev, version] = await Promise.all([
    requireRoute(read, '/'),
    requireRoute(read, deepRoute),
    requireRoute(read, '/dev/'),
    requireRoute(read, versionPath),
  ]);
  const rootHtml = root.toString('utf8');
  const deepHtml = deep.toString('utf8');
  const devHtml = dev.toString('utf8');
  const versionHtml = version.toString('utf8');

  if (canonicalFromHtml(rootHtml) !== `${productionOrigin}/`) {
    throw new Error('/ is not root-canonical released documentation');
  }
  if (canonicalFromHtml(deepHtml) !== `${productionOrigin}${deepRoute}`) {
    throw new Error(`${deepRoute} is not canonical at the released root`);
  }
  if (canonicalFromHtml(devHtml) !== `${productionOrigin}/dev/`) {
    throw new Error('/dev/ is not canonical at the protected-main mount');
  }
  if (canonicalFromHtml(versionHtml) !== `${productionOrigin}${versionPath}`) {
    throw new Error(`${versionPath} is not canonical at the immutable version route`);
  }
  if (!rootHtml.includes(versionPath)) {
    throw new Error(`/ does not expose version navigation to ${versionPath}`);
  }
  if (!rootHtml.includes('Released docs.')) {
    throw new Error('/ does not identify the promoted bundle as released documentation');
  }
  if (/registry-docset-redirect/.test(rootHtml)) {
    throw new Error('/ still contains a version redirect document');
  }

  // Search, sitemap, and machine-readable routes on both mounts. The site
  // publishes no static asset under /generated/: the only machine-readable
  // artifact Relay V2 exposes is the OpenAPI document each deployment serves
  // from its own runtime, which no site deployment can vouch for.
  for (const route of [
    '/pagefind/pagefind.js',
    '/pagefind/pagefind-entry.json',
    '/sitemap-index.xml',
    '/index.md',
    '/dev/llms.txt',
    '/dev/index.md',
    // The AGENTS.md of a new registry project names these pages in each tree.
    ...['/', '/dev/', versionPath].flatMap((tree) => [
      `${tree}configure/breg.md`,
      `${tree}configure/run-a-project-with-rstack-dev.md`,
    ]),
  ]) {
    await requireRoute(read, route);
  }
  const routes = indexedRoutes((await requireRoute(read, '/llms.txt')).toString('utf8'));
  // The root and the version tree come from one release. A release whose
  // /llms.txt lists no pages was built before its version tree had the file.
  if (routes.some((route) => route.endsWith('.md'))) await requireRoute(read, `${versionPath}llms.txt`);
  await requireAll(read, routes);
  return { deepRoute, releasedTag, versionPath };
}

export function parseSmokeArgs(args) {
  const parsed = { deepRoute: '/start/evidence-quickstart/' };
  while (args.length > 0) {
    const option = args.shift();
    if (option === '--root' && args[0]) parsed.root = resolve(args.shift());
    else if (option === '--url' && args[0]) parsed.url = args.shift();
    else if (option === '--released-tag' && args[0]) parsed.releasedTag = args.shift();
    else if (option === '--deep-route' && args[0]) parsed.deepRoute = args.shift();
    else if (option === '--attempts' && args[0]) parsed.attempts = Number(args.shift());
    else {
      throw new Error(
        'usage: smoke-docs-deployment.mjs (--root <dist>|--url <origin>) ' +
          '--released-tag <tag> [--deep-route <path>] [--attempts <count>]',
      );
    }
  }
  if ((!parsed.root && !parsed.url) || (parsed.root && parsed.url)) {
    throw new Error('exactly one of --root or --url is required');
  }
  if (
    parsed.attempts !== undefined &&
    (!Number.isSafeInteger(parsed.attempts) || parsed.attempts < 1 || parsed.attempts > 20)
  ) {
    throw new Error('--attempts must be an integer from 1 through 20');
  }
  return parsed;
}

export async function runSmokeDeployment(args, {
  now = () => performance.now(),
  sleep = (delay) => new Promise((resolveWait) => setTimeout(resolveWait, delay)),
} = {}) {
  const parsed = parseSmokeArgs([...args]);
  checkedVersionPath(parsed.releasedTag, parsed.deepRoute);
  const origin = parsed.url ? new URL(parsed.url) : null;
  const started = now();
  const deadline = origin ? started + propagationWindowMs : Infinity;
  const attempts = parsed.attempts ?? (origin ? Infinity : 1);
  let delay = 5_000;
  let failure;
  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    const remaining = deadline - now();
    if (remaining <= 0) break;
    const signal = origin
      ? AbortSignal.timeout(Math.ceil(Math.min(remaining, maxLiveAttemptMs)))
      : undefined;
    const read = origin
      ? (pathname, method) => liveReader(origin, pathname, signal, method)
      : (pathname) => localReader(parsed.root, pathname);
    try {
      const result = await smokeDocsDeployment({ ...parsed, read });
      return { ...result, elapsedMs: now() - started };
    } catch (error) {
      failure = error;
      const wait = Math.min(delay, deadline - now());
      if (attempt === attempts || wait <= 0) break;
      await sleep(wait);
      if (origin) delay = Math.min(delay * 2, maxRetryDelayMs);
    }
  }
  throw failure ?? new Error('Docs smoke timed out before the first attempt');
}

async function main(args) {
  const result = await runSmokeDeployment(args);
  console.log(
    `Docs smoke passed for /, ${result.deepRoute}, /dev/, ${result.versionPath}, ` +
      'Pagefind, sitemap, llms.txt with every address it names, and machine-readable docs. ' +
      `First success after ${(result.elapsedMs / 1_000).toFixed(1)} seconds.`,
  );
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  main(process.argv.slice(2)).catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}

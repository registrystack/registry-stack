import { createHash } from 'node:crypto'
import { readFile, realpath } from 'node:fs/promises'
import { isAbsolute, join, relative, sep } from 'node:path'
import { pathToFileURL } from 'node:url'
import { serve } from 'srvx/node'

const functionName = 'register-business'
const functionPath = '/functions/' + functionName
const pages = new Map([
  ['/index.html', 'text/html; charset=utf-8'],
  ['/app.js', 'text/javascript; charset=utf-8'],
  ['/service.css', 'text/css; charset=utf-8'],
])

async function readBundleFile(root, path) {
  const resolved = await realpath(join(root, path))
  const location = relative(root, resolved)
  if (location === '..' || location.startsWith('..' + sep) || isAbsolute(location)) {
    throw new Error('A runtime file leaves the bundle.')
  }
  return readFile(resolved)
}

async function readBundle(directory) {
  if (!isAbsolute(directory ?? '')) throw new Error('Use an absolute preview bundle directory.')
  const root = await realpath(directory)
  const manifestBytes = await readBundleFile(root, 'manifest.json')
  const manifest = JSON.parse(manifestBytes)
  if (manifest.product?.id !== 'businesses' || manifest.product.profile !== 'business-registrar'
    || !Array.isArray(manifest.functions) || manifest.functions.length !== 1 || manifest.functions[0] !== functionName
    || typeof manifest.staticOutput !== 'string' || !manifest.staticOutput || isAbsolute(manifest.staticOutput)) {
    throw new Error('Use the business-registration preview bundle.')
  }
  const modulePath = 'functions/' + functionName + '.mjs'
  const files = new Map([['manifest.json', manifestBytes]])
  for (const path of [modulePath, ...Array.from(pages.keys(), name => join(manifest.staticOutput, name))]) {
    files.set(path, await readBundleFile(root, path))
  }
  const hashes = Array.from(files, ([path, bytes]) => [path, createHash('sha256').update(bytes).digest('hex')])
  const digest = createHash('sha256').update(JSON.stringify(hashes)).digest('hex')
  return {
    digest,
    module: files.get(modulePath),
    assets: new Map(Array.from(pages.keys(), path => [path, files.get(join(manifest.staticOutput, path))])),
  }
}

export async function bundleDigest(directory) {
  return (await readBundle(directory)).digest
}

async function requestFunction(request, handle) {
  const url = new URL(request.url)
  if (url.pathname !== functionPath || url.search) return new Response(null, { status: 404 })
  if (request.method !== 'POST') return new Response(null, { status: 405, headers: { allow: 'POST' } })
  // The checked Envoy route supplies the caller's bearer over private loopback.
  if (!/^Bearer [A-Za-z0-9._-]+$/u.test(request.headers.get('authorization') ?? '')) {
    return new Response(null, { status: 401, headers: { 'cache-control': 'no-store' } })
  }
  // Read through srvx's limit before the function can catch a body read error.
  const body = await request.arrayBuffer()
  return handle(new Request(request.url, { method: request.method, headers: request.headers, body }))
}

function requestPage(request, assets) {
  const pathname = new URL(request.url).pathname
  const path = pathname === '/' ? '/index.html' : pathname
  const bytes = assets.get(path)
  if (!bytes) return new Response(null, { status: 404 })
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return new Response(null, { status: 405, headers: { allow: 'GET, HEAD' } })
  }
  return new Response(request.method === 'GET' ? bytes : null, {
    headers: {
      'content-type': pages.get(path),
      'x-content-type-options': 'nosniff',
      // The same policy the rstack dev preview gateway sends with the page.
      'content-security-policy': "default-src 'self'; base-uri 'none'; frame-ancestors 'none'",
    },
  })
}

export async function startHost(directory, expectedDigest, { functionsPort = 8300, pagesPort = 8200 } = {}) {
  const bundle = await readBundle(directory)
  if (bundle.digest !== expectedDigest) throw new Error('The preview bundle digest differs from the deployment pin.')
  // Import the bytes that were checked. The compiler emits a self-contained ESM module.
  const { default: createHandler } = await import('data:text/javascript;base64,' + bundle.module.toString('base64'))
  const handle = await createHandler({ products: { businesses: { baseUrl: 'http://127.0.0.1:8100' } } })
  if (typeof handle !== 'function') throw new TypeError('The compiled registration module must create a handler.')

  const options = { hostname: '127.0.0.1', silent: true, gracefulShutdown: false }
  const functions = serve({
    ...options,
    port: functionsPort,
    maxRequestBodySize: 32_768,
    fetch: request => requestFunction(request, handle),
    error(error) {
      if (error?.code === 'ERR_BODY_TOO_LARGE') return new Response(null, { status: 413 })
      console.error('The registration function could not complete its request.')
      return new Response(null, { status: 500 })
    },
  })
  const staticPages = serve({ ...options, port: pagesPort, fetch: request => requestPage(request, bundle.assets) })
  try {
    await Promise.all([functions.ready(), staticPages.ready()])
  } catch (error) {
    await Promise.allSettled([functions.close(true), staticPages.close(true)])
    throw error
  }
  return {
    functionsOrigin: new URL(functions.url).origin,
    pagesOrigin: new URL(staticPages.url).origin,
    close: () => Promise.all([functions.close(true), staticPages.close(true)]),
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (process.argv[2] === '--digest') {
    console.log(await bundleDigest(process.argv[3]))
  } else {
    try {
      const host = await startHost(process.env.BUSINESS_BUNDLE, process.env.BUSINESS_BUNDLE_SHA256)
      const stop = () => host.close().catch(() => {
        console.error('The reference host could not close its listeners.')
        process.exitCode = 1
      })
      process.once('SIGINT', stop)
      process.once('SIGTERM', stop)
    } catch (error) {
      const message = error.message === 'The preview bundle digest differs from the deployment pin.'
        ? error.message
        : 'The reference host could not load its checked bundle or start its private listeners.'
      // The error code (for example ENOENT or EADDRINUSE) names the cause without file contents.
      console.error(error?.code ? `${message} (${error.code})` : message)
      process.exitCode = 1
    }
  }
}

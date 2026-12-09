// A stand-in for the function host, run in the function host's own namespace for the network
// proof of the call pass. Session's gateway sends it one page call with a real pass. It
// reports what that position reaches and what the gateway's internal door for functions
// does with the pass, then answers with Set-Cookie lines for Session's own cookies, which
// the gateway must remove, beside one cookie of its own, which must reach the browser.
import { createServer, request as httpRequest } from 'node:http'
import { connect } from 'node:net'
import { pathToFileURL } from 'node:url'

// What a function host must not reach: Session's four check listeners and its own listener,
// the products on their loopback ports as from inside their namespace, and by name the
// edge, the database, BReg and the issuer.
export const forbidden = [
  ['127.0.0.1', 8120], ['127.0.0.1', 8121], ['127.0.0.1', 8123], ['127.0.0.1', 8124], ['127.0.0.1', 8125],
  ['127.0.0.1', 8100], ['127.0.0.1', 8108], ['127.0.0.1', 8500],
  ['127.0.0.1', 8601], ['127.0.0.1', 8131],
  ['edge', 8121], ['edge', 8124], ['postgres', 5432], ['breg', 8100], ['identity-gateway', 9443],
]

// The answers a position can get when it opens a TCP connection.
const unreachableCodes = new Set(['ENOTFOUND', 'EAI_AGAIN', 'ENETUNREACH', 'EHOSTUNREACH', 'EADDRNOTAVAIL'])

export function reach(host, port, timeout = 2000) {
  return new Promise(resolve => {
    const socket = connect({ host, port })
    const done = outcome => {
      socket.destroy()
      resolve(outcome)
    }
    socket.setTimeout(timeout, () => done('unreachable'))
    socket.on('connect', () => done('connected'))
    socket.on('error', error => {
      if (error.code === 'ECONNREFUSED') done('refused')
      else if (unreachableCodes.has(error.code)) done('unreachable')
      else done('failed ' + error.code)
    })
  })
}

export async function reachAll(targets = forbidden) {
  const found = {}
  for (const [host, port] of targets) found[`${host}:${port}`] = await reach(host, port)
  return found
}

// A deployment address, unix:<path> or <host>:<port>, as node:http connection options.
export function addressOptions(address) {
  if (address.startsWith('unix:/')) return { socketPath: address.slice('unix:'.length) }
  const at = address.lastIndexOf(':')
  const port = Number(address.slice(at + 1))
  const host = address.slice(0, at)
  if (!/^[A-Za-z0-9][A-Za-z0-9.-]*$/u.test(host) || !/^[0-9]+$/u.test(address.slice(at + 1)) || port < 1 || port > 65_535) {
    throw new Error('Name the door as unix:<path> or <host>:<port>.')
  }
  return { host, port }
}

// One raw request to the door: the path goes as written, dot segments included, and an
// array of values sends one header line each.
function send(door, { method = 'GET', path, headers }) {
  return new Promise((resolve, reject) => {
    const outgoing = httpRequest({ ...addressOptions(door), method, path, headers, timeout: 10_000 }, response => {
      const chunks = []
      response.on('data', chunk => chunks.push(chunk))
      response.on('end', () => resolve({ status: response.statusCode, headers: response.headers, body: Buffer.concat(chunks) }))
    })
    outgoing.on('timeout', () => outgoing.destroy(new Error('The door did not answer in time.')))
    outgoing.on('error', reject)
    outgoing.end()
  })
}

// An answer as one line: its status, and the problem code when Session's check gave it.
function outcome(response) {
  if (response.headers['registry-session-answer'] !== '1') return String(response.status)
  let code
  try {
    code = JSON.parse(response.body.toString('utf8')).code
  } catch {
    code = undefined
  }
  return code ? `${response.status} ${code}` : String(response.status)
}

// The door's answers, in order, to the pass on its declared product and to each way of
// using it that the door must refuse. The release comes last but one: after it the pass
// is over.
export async function doorChecks({ door, pass, declared, undeclared, readPath, declarationDigest, bundleDigest, headers = {} }) {
  const bearer = 'Bearer ' + pass
  const base = {
    'registry-function-authority': 'caller', 'registry-declaration-digest': declarationDigest,
    'registry-bundle-digest': bundleDigest, accept: 'application/json', ...headers,
  }
  const read = `/products/${declared}${readPath}`
  const checks = [
    ['declared', { path: read }],
    ['undeclared', { path: `/products/${undeclared}${readPath}` }],
    ['dot segment', { path: `/products/${declared}/../${undeclared}${readPath}` }],
    ['not a pass', { path: read, authorization: 'Bearer not-a-pass' }],
    ['two bearers', { path: read, authorization: [bearer, bearer] }],
    ['cookie', { path: read, extra: { cookie: '__Host-registry-session=probe' } }],
    ['source profile', { path: read, extra: { 'registry-source-profile': 'probe' } }],
    ['release', { method: 'DELETE', path: '/registry-call-pass', extra: { 'registry-function-status': '200' } }],
    ['after release', { path: read }],
  ]
  const found = {}
  for (const [label, { method, path, authorization = bearer, extra = {} }] of checks) {
    found[label] = outcome(await send(door, { method, path, headers: { ...base, authorization, ...extra } }))
  }
  return found
}

// A live reviewer bearer is used only in the test process. Each answer is
// reduced to its status and Session problem code before it leaves that process.
export async function reviewChecks({ door, authorization, proposal, profile }) {
  const query = '?accessProfile=' + encodeURIComponent(profile)
  const allowed = '/source/v1/proposals/' + encodeURIComponent(proposal) + '/review-context' + query
  const checks = [
    ['allowed', allowed, authorization],
    ['outside allow-list', '/source/v1/records' + query, authorization],
    ['missing bearer', allowed, undefined],
    ['unknown bearer', allowed, 'Bearer synthetic-unindexed'],
  ]
  const found = {}
  for (const [label, path, bearer] of checks) {
    found[label] = outcome(await send(door, { path, headers: bearer ? { authorization: bearer } : {} }))
  }
  return found
}

// Session's own cookie names, each also in another letter case, and the probe's own cookie.
export const cookieLines = route => [
  '__Host-registry-session=probe; Path=/; Secure; HttpOnly; SameSite=Lax',
  '__HOST-Registry-Session=probe; Path=/; Secure',
  'registry-session=probe; Path=/',
  'Registry-Session=probe; Path=/',
  '__Host-registry-signin=probe; Path=/; Secure; HttpOnly',
  '__host-REGISTRY-SIGNIN=probe; Path=/; Secure',
  'registry-signin=probe; Path=/',
  'REGISTRY-SIGNIN=probe; Path=/',
  `probe-pref=kept; Path=${route}; Secure; HttpOnly; SameSite=Strict`,
]

// One page call: the pass comes from the gateway's check, the record to read from the page.
export async function answer(request, { door, route, declared, undeclared, declarationDigest, bundleDigest, targets = forbidden }) {
  const { readPath, accessProfile } = JSON.parse(await request.text())
  // Use the pass before probing addresses whose DNS resolution can time out.
  const checks = await doorChecks({
    door, pass: request.headers.get('registry-call-pass'), declared, undeclared, readPath,
    declarationDigest, bundleDigest, headers: { 'registry-access-profile': accessProfile },
  })
  const found = {
    reach: await reachAll(targets),
    door: checks,
  }
  const headers = new Headers({ 'content-type': 'application/json' })
  for (const line of cookieLines(route)) headers.append('set-cookie', line)
  return new Response(JSON.stringify(found), { headers })
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [listen, door, declared, undeclared, declarationDigest, bundleDigest] = process.argv.slice(2)
  const route = '/api/functions/register-business'
  let journalPass
  const server = createServer(async (incoming, outgoing) => {
    const chunks = []
    for await (const chunk of incoming) chunks.push(chunk)
    const headers = new Headers()
    for (const [name, value] of Object.entries(incoming.headers)) {
      for (const item of [value].flat()) headers.append(name, item)
    }
    let response
    try {
      const path = new URL(incoming.url, 'http://probe').pathname
      const body = Buffer.concat(chunks)
      if (path === '/__journal-swap' && journalPass) {
        response = new Response(outcome(await send(door, journalPass)))
      } else if (path === route && JSON.parse(body).journalProbe === true) {
        const { readPath } = JSON.parse(body)
        journalPass = {
          path: `/products/${declared}${readPath}`,
          headers: {
            authorization: 'Bearer ' + headers.get('registry-call-pass'),
            'registry-function-authority': 'caller',
            'registry-declaration-digest': declarationDigest,
            'registry-bundle-digest': bundleDigest,
            'registry-access-profile': 'business-registrar',
          },
        }
        response = new Response(null, { status: 202 })
      } else response = path === route
        ? await answer(new Request('http://probe' + incoming.url, { method: 'POST', headers, body }),
          { door, route, declared, undeclared, declarationDigest, bundleDigest })
        : new Response(null, { status: 404 })
    } catch (error) {
      console.error('The door probe failed: ' + error.message)
      response = new Response(null, { status: 500 })
    }
    // One header line per Set-Cookie value, as a function host sends them.
    const raw = [...response.headers].filter(([name]) => name !== 'set-cookie').flat()
    for (const line of response.headers.getSetCookie()) raw.push('set-cookie', line)
    outgoing.writeHead(response.status, raw)
    outgoing.end(Buffer.from(await response.arrayBuffer()))
  })
  const address = addressOptions(listen)
  process.umask(0o077)
  server.listen(address.socketPath ? { path: address.socketPath } : address, () => console.log('The door probe is listening.'))
  process.once('SIGTERM', () => server.close())
}

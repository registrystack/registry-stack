import { createHash, randomBytes } from 'node:crypto'
import { createServer } from 'node:http'
import { localId } from './config.mjs'

// The headers the gateway sets on a call it admits to a function. A copy of
// `functionCallHeaders` in the client package's core.ts, which the preview
// tests hold this one equal to, because the published preview does not ship
// that file.
export const functionCallHeaders = Object.freeze({
  pass: 'registry-call-pass',
  id: 'registry-call-id',
  caller: 'registry-call-caller',
  principal: 'registry-call-principal',
})

// A function call's deadline, from its arrival at the gateway.
export const functionTimeoutMs = 10_000

const passPattern = /^Bearer ([A-Za-z0-9_-]{43})$/u

// The store keeps a digest of each pass, never the pass itself.
const digest = pass => createHash('sha256').update(pass).digest('base64url')

// The live call passes of one run, shared by every actor's gateway and the
// internal listener. A pass is bound to one function call: the function's
// name, the call ID, the product IDs the function declares, the call's
// deadline and the gateway that admitted it, which forwards the product calls
// made with it.
export function createCallPasses() {
  const live = new Map()
  return {
    mint({ functionName, callId, products, deadline, forward }) {
      if (typeof forward !== 'function') throw new TypeError('A call pass needs the gateway that forwards its calls.')
      const pass = randomBytes(32).toString('base64url')
      live.set(digest(pass), Object.freeze({ functionName, callId, products: new Set(products), deadline, forward }))
      return pass
    },
    // The call a pass belongs to, while it lives and before its deadline.
    find(pass) {
      const key = digest(pass)
      const entry = live.get(key)
      if (entry === undefined) return undefined
      if (performance.now() >= entry.deadline) {
        live.delete(key)
        return undefined
      }
      return entry
    },
    end(pass) {
      live.delete(digest(pass))
    },
  }
}

function refuse(response, status) {
  response.writeHead(status, { 'cache-control': 'no-store', connection: 'close', 'content-length': '0' }).end()
}

// The run's internal listener, on loopback and its own port. A function's
// clients send their product calls here as
// `/registry/<product>/<product path>` with `Authorization: Bearer <pass>`.
// It accepts a live pass, before its deadline, for one of the products its
// function declares, and the gateway that admitted the call forwards it with
// the actor's own credential for that product. It refuses anything else with
// a plain 401 (no live pass) or 403, and no detail.
export async function startCallListener({ passes, port = 0, log = message => console.error(message) }) {
  let host
  const server = createServer((request, response) => {
    const { headers, headersDistinct, url: rawTarget } = request
    const authorization = headersDistinct.authorization
    const pass = authorization?.length === 1 ? passPattern.exec(authorization[0])?.[1] : undefined
    const call = pass === undefined ? undefined : passes.find(pass)
    if (call === undefined) {
      refuse(response, 401)
      return
    }
    const [rawPath, ...search] = rawTarget.split('?')
    const [empty, prefix, product, ...rest] = rawPath.split('/')
    if (headers.host !== host || headersDistinct.host?.length !== 1 || empty !== '' || prefix !== 'registry'
      || !call.products.has(product) || rest.length === 0) {
      log('Function ' + call.functionName + ' call ' + call.callId + ': a call'
        + (prefix === 'registry' && localId.test(product ?? '') ? ' to ' + product : '') + ' was refused.')
      refuse(response, 403)
      return
    }
    call.forward(request, response, product, '/' + rest.join('/'), search.join('?')).catch(() => {
      log('Function ' + call.functionName + ' call ' + call.callId + ': a call to ' + product + ' could not complete.')
      if (!response.headersSent) refuse(response, 502)
      else response.destroy()
    })
  })
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, '127.0.0.1', resolve)
  })
  host = '127.0.0.1:' + server.address().port
  return {
    origin: 'http://' + host,
    close() {
      return new Promise((resolve, reject) => {
        server.close(error => error ? reject(error) : resolve())
        server.closeAllConnections()
      })
    },
  }
}

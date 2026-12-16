import { pathToFileURL } from 'node:url'

const calls = new Map()
const publicResponses = new Map()
const send = message => {
  if (process.connected) process.send(message)
}
const storeRequests = new Map()
let storeSequence = 0
let binding
let host

// The host side of ctx.store. The dev parent holds the run's store and answers
// only for the collections this function lists.
function hostStore() {
  const ask = (operation, collection, args) => new Promise((resolve, reject) => {
    if (!process.connected) return reject(new Error('The dev store cannot be reached.'))
    const id = ++storeSequence
    storeRequests.set(id, { resolve, reject })
    process.send({ kind: 'store', id, operation, collection, args }, error => {
      if (!error) return
      storeRequests.delete(id)
      reject(error)
    })
  })
  return Object.freeze(Object.fromEntries(['get', 'put', 'delete', 'list'].map(operation =>
    [operation, (collection, ...args) => ask(operation, collection, args)])))
}

function freezeConnections(connections) {
  if (!connections || typeof connections !== 'object') return
  for (const value of Object.values(connections)) {
    if (!value || typeof value !== 'object') continue
    if (value.tls && typeof value.tls === 'object') Object.freeze(value.tls)
    Object.freeze(value)
  }
  Object.freeze(connections)
}

async function initialize({ name, module, options, store }) {
  try {
    binding = (await import(pathToFileURL(module))).default
  } catch {
    send({ kind: 'invalid', reason: 'import' })
    return
  }
  if (typeof binding?.handle !== 'function' || typeof binding.notStarted !== 'function') {
    send({ kind: 'invalid', reason: 'binding' })
    return
  }
  if (binding.name !== name) {
    send({ kind: 'invalid', reason: 'name', name: typeof binding.name === 'string' ? binding.name : undefined })
    return
  }
  freezeConnections(options?.connections)
  host = Object.freeze({ ...options, ...(store === true && { store: hostStore() }), log: line => send({ kind: 'log', line }) })
  send({ kind: 'ready' })
}

async function start({ id, url, method, headers, body, publicCall }) {
  const controller = new AbortController()
  const call = { controller }
  calls.set(id, call)
  const publicResponse = publicCall ? Promise.withResolvers() : undefined
  if (publicResponse) publicResponses.set(id, publicResponse.resolve)
  const callHost = publicResponse ? Object.freeze({ ...host, publicResponseStatus: publicResponse.promise }) : host
  const request = new Request(url, { method, headers, body, signal: controller.signal })
  const response = await binding.handle(request, callHost)
  if (controller.signal.aborted) {
    await response.body?.cancel()
    return
  }
  if (response.body) call.reader = response.body.getReader()
  else calls.delete(id)
  send({ kind: 'answer', id, status: response.status, statusText: response.statusText,
    headers: [...response.headers], stream: !!call.reader })
}

async function pull(id, call) {
  while (!call.chunk?.length) {
    const next = await call.reader.read()
    if (next.done) {
      calls.delete(id)
      send({ kind: 'end', id })
      return
    }
    call.chunk = next.value
  }
  const bytes = call.chunk.subarray(0, 64 * 1024)
  call.chunk = call.chunk.subarray(bytes.length)
  send({ kind: 'chunk', id, bytes })
}

process.on('message', async message => {
  const { kind, id } = message
  if (kind === 'init') {
    await initialize(message)
    return
  }
  if (kind === 'store-answer' || kind === 'store-failed') {
    const request = storeRequests.get(id)
    storeRequests.delete(id)
    if (kind === 'store-answer') request?.resolve(message.result)
    else request?.reject(new Error('The dev store refused the operation.'))
    return
  }
  if (kind === 'public-response-status') {
    // Body completion and cancellation can both precede the gateway's status.
    publicResponses.get(id)?.(message.status)
    publicResponses.delete(id)
    return
  }
  const call = calls.get(id)
  try {
    if (kind === 'call') await start(message)
    if (kind === 'pull' && call) await pull(id, call)
    if (kind === 'cancel' && call) {
      calls.delete(id)
      call.controller.abort()
      await call.reader?.cancel()
    }
  } catch {
    calls.delete(id)
    send({ kind: 'failed', id })
  }
})
process.once('disconnect', () => process.exit())

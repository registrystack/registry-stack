import { execFile, fork } from 'node:child_process'
import { constants } from 'node:fs'
import { access, lstat, open, realpath, stat } from 'node:fs/promises'
import { delimiter, dirname, join, resolve } from 'node:path'
import { promisify } from 'node:util'
import { functionCallHeaders, publicCallerHeader } from './call-pass.mjs'
import { previewNotStartedHeader } from './host.mjs'
import { singleLogLine } from './log.mjs'

const startupMs = 10_000
const probeMs = 2_000
const runExecutable = promisify(execFile)
const validTrace = /^[0-9a-f]{32}$/u

// The binding's overload response is generated host policy. The runner can
// return it without dispatching anything to a function.
function functionProblem(request, status, suffix, title, detail, extraHeaders) {
  const headers = new Headers(extraHeaders)
  headers.set('content-type', 'application/problem+json')
  headers.set('cache-control', 'private, no-store')
  headers.set('x-content-type-options', 'nosniff')
  const publicCall = request.headers.get(functionCallHeaders.caller) === publicCallerHeader
  const id = publicCall ? null : request.headers.get(functionCallHeaders.id)
  const trace = id && validTrace.test(id) ? { traceId: id } : {}
  if (trace.traceId) headers.set(functionCallHeaders.id, id)
  return Response.json({
    type: 'https://id.registrystack.org/problems/registry-platform/function/' + suffix,
    title, status, code: 'function.' + suffix, detail, ...trace, outcomeUnknown: false,
  }, { status, headers })
}

function notStarted(request) {
  return functionProblem(request, 503, 'not-started', 'Function not started',
    'The function did not start this call. Try again.', { 'retry-after': '1' })
}

function disconnected(request) {
  const answer = notStarted(request)
  answer.headers.set(previewNotStartedHeader, '1')
  return answer
}

function launchError(name, detail) {
  if (detail?.reason === 'binding') {
    return new Error('functions/' + name + '/index.ts must export default defineFunction(' + JSON.stringify(name) + ', handler).')
  }
  if (detail?.reason === 'name') {
    return new Error('functions/' + name + '/index.ts defines ' + JSON.stringify(detail.name)
      + '. The name given to defineFunction must be its folder name.')
  }
  return new Error('Cannot initialize preview function ' + name + '. Check functions/' + name + '/index.ts.')
}

// Probe the same namespaces, Node binary and runtime mounts used for function
// launches, without mounting or importing any preview code.
async function resolveSandbox() {
  if (process.platform !== 'linux') return { availability: 'requires-linux' }
  let executable
  for (const directory of (process.env.PATH ?? '/usr/bin:/bin').split(delimiter)) {
    if (!directory) continue
    const candidate = resolve(directory, 'bwrap')
    try {
      if (!(await stat(candidate)).isFile()) continue
      await access(candidate, constants.X_OK)
      executable = candidate
      break
    } catch (error) {
      if (!['ENOENT', 'ENOTDIR', 'EACCES'].includes(error.code)) return { availability: 'bubblewrap-unavailable' }
    }
  }
  if (!executable) return { availability: 'bubblewrap-missing' }
  try {
    const mounts = await sandboxRuntimeMounts()
    await runExecutable(executable, [...sandboxArgs(mounts), '--eval', 'process.exit(0)'], {
      env: {}, timeout: probeMs, killSignal: 'SIGKILL', maxBuffer: 4096,
    })
    return { availability: 'bubblewrap', executable, mounts }
  } catch {
    return { availability: 'bubblewrap-unavailable' }
  }
}

async function sandboxRuntimeMounts() {
  return [
    '--ro-bind', await realpath(process.execPath), '/node',
    '--ro-bind', '/usr/lib', '/usr/lib',
    '--symlink', 'usr/lib', '/lib',
    '--ro-bind-try', '/lib64', '/lib64',
    '--ro-bind-try', '/etc/ld.so.cache', '/etc/ld.so.cache',
    '--ro-bind-try', '/etc/resolv.conf', '/etc/resolv.conf',
    '--ro-bind-try', '/etc/hosts', '/etc/hosts',
    '--ro-bind-try', '/etc/nsswitch.conf', '/etc/nsswitch.conf',
  ]
}

function sandboxArgs(mounts) {
  return [
    '--unshare-user', '--unshare-pid', '--unshare-ipc', '--unshare-uts',
    '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
    '--proc', '/proc', '--dev', '/dev', ...mounts, '--chdir', '/', '--',
    '/node', '--permission',
  ]
}

async function readBody(request, limit, signal) {
  if (!request.body) return null
  const reader = request.body.getReader()
  const chunks = []
  let length = 0
  const cancel = () => { void reader.cancel(signal.reason).catch(() => undefined) }
  signal.addEventListener('abort', cancel, { once: true })
  try {
    signal.throwIfAborted()
    for (;;) {
      const { done, value } = await reader.read()
      signal.throwIfAborted()
      if (done) return Buffer.concat(chunks, length)
      length += value.byteLength
      if (length > limit) {
        cancel()
        return undefined
      }
      chunks.push(value)
    }
  } finally {
    signal.removeEventListener('abort', cancel)
  }
}

async function startChild(entry, { name, module, host, log, scrub = value => value, caFiles = [] }, retired, sandbox) {
  const metadata = await lstat(module).catch(() => undefined)
  if (!metadata?.isFile()) throw launchError(name)
  const sandboxed = sandbox.availability === 'bubblewrap'
  let childEntry = entry
  let childModule = module
  let execPath = process.execPath
  let execArgv = []
  if (sandboxed) {
    childEntry = '/child.mjs'
    childModule = '/function.mjs'
    execPath = sandbox.executable
    const mounts = [...sandbox.mounts, '--ro-bind', await realpath(entry), childEntry, '--ro-bind', module, childModule]
    for (const file of caFiles) mounts.push('--ro-bind', await realpath(file), file)
    execArgv = [...sandboxArgs(mounts), ...[childEntry, childModule, ...caFiles].map(file => '--allow-fs-read=' + file)]
  }
  const child = fork(childEntry, [], {
    execPath, execArgv, env: {}, stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
    serialization: 'advanced',
  })
  const ready = Promise.withResolvers()
  const calls = new Map()
  const publicResponses = new Map()
  let sequence = 0
  let lastDeadline = 0
  let stopped = false
  let retireTimer
  const fail = () => {
    ready.reject(new Error(sandboxed
      ? 'Cannot start the sandbox for preview function ' + name + '. Check Bubblewrap and function initialization.'
      : 'Cannot start the child for preview function ' + name + '. Check function initialization.'))
    for (const call of calls.values()) call.fail(new Error('The preview function child exited.'))
    for (const result of publicResponses.values()) result.resolve(500)
    publicResponses.clear()
  }
  const stop = () => {
    if (stopped) return
    stopped = true
    clearTimeout(retireTimer)
    fail()
    child.kill('SIGKILL')
  }
  const send = (message, onError = fail) => {
    if (!child.connected) return onError()
    child.send(message, error => { if (error) onError() })
  }

  child.on('error', fail)
  child.once('close', () => {
    clearTimeout(retireTimer)
    retired.delete(stop)
    fail()
  })
  child.once('disconnect', fail)
  child.on('message', message => {
    if (!message || typeof message !== 'object') return
    if (message.kind === 'log') {
      const { line } = message
      if (typeof line?.message === 'string' && ['debug', 'info', 'warn', 'error'].includes(line.level)) {
        log({ level: line.level, function: name, callId: typeof line.callId === 'string' ? line.callId : undefined,
          message: line.message })
      }
    }
    if (message.kind === 'ready') ready.resolve()
    if (message.kind === 'invalid') ready.reject(launchError(name, { ...message,
      name: typeof message.name === 'string' ? singleLogLine(scrub(message.name)) : undefined }))
    calls.get(message.id)?.receive(message)
  })
  const timer = setTimeout(fail, startupMs)
  try {
    send({ kind: 'init', name, module: childModule, options: host })
    await ready.promise
  } catch (error) {
    stop()
    throw error
  } finally {
    clearTimeout(timer)
  }

  return {
    stop,
    retire() {
      const remaining = lastDeadline - performance.now()
      if (remaining <= 0 || !child.connected) stop()
      else {
        retired.add(stop)
        retireTimer = setTimeout(stop, Math.ceil(remaining))
      }
    },
    notStarted,
    // The gateway owns the final status after it has decoded and bounded the
    // answer. The receipt may arrive after the host has closed the stream.
    expectPublicResponse(callId) {
      if (stopped || !child.connected || publicResponses.has(callId)) return
      const result = Promise.withResolvers()
      publicResponses.set(callId, result)
      return status => {
        if (publicResponses.get(callId) !== result) return
        publicResponses.delete(callId)
        result.resolve(status)
      }
    },
    async handle(request, timeout, bodyBytes) {
      if (stopped || !child.connected) return disconnected(request)
      const deadline = performance.now() + timeout
      const signal = AbortSignal.any([request.signal, AbortSignal.timeout(timeout)])
      let body
      try {
        body = await readBody(request, bodyBytes, signal)
      } catch (error) {
        if (signal.aborted) return disconnected(request)
        throw error
      }
      if (body === undefined) return functionProblem(request, 413, 'body-too-large', 'Function body too large',
        'The request body exceeds the function limit.')
      if (signal.aborted) return disconnected(request)
      if (stopped || !child.connected) return disconnected(request)
      const id = ++sequence
      const answer = Promise.withResolvers()
      let streamController
      let responded = false
      let pull
      const finish = () => {
        signal.removeEventListener('abort', abort)
        calls.delete(id)
        pull?.resolve()
      }
      const failCall = error => {
        if (!calls.has(id)) return
        finish()
        if (responded) streamController.error(error)
        else answer.reject(error)
      }
      const cancel = () => {
        finish()
        if (child.connected) send({ kind: 'cancel', id })
      }
      const abort = () => {
        failCall(signal.reason)
        if (child.connected) send({ kind: 'cancel', id })
      }
      calls.set(id, {
        fail: failCall,
        receive(message) {
          try {
            switch (message.kind) {
              case 'answer': {
                if (streamController || (typeof message.stream !== 'boolean') || !Array.isArray(message.headers)) {
                  throw new Error('Invalid preview function response.')
                }
                const stream = message.stream ? new ReadableStream({
                  start(controller) { streamController = controller },
                  pull() {
                    pull = Promise.withResolvers()
                    send({ kind: 'pull', id }, () => failCall(new Error('The preview function child disconnected.')))
                    return pull.promise
                  },
                  cancel,
                }) : null
                const { status, statusText, headers } = message
                const response = new Response(stream, { status, statusText, headers })
                responded = true
                answer.resolve(response)
                if (!stream) finish()
                break
              }
              case 'chunk':
                if (!pull || !ArrayBuffer.isView(message.bytes) || message.bytes.byteLength > 64 * 1024) {
                  throw new Error('Invalid preview function response chunk.')
                }
                streamController.enqueue(message.bytes)
                pull.resolve()
                pull = undefined
                break
              case 'end':
                streamController.close()
                finish()
                break
              case 'failed':
                failCall(new Error('The preview function child could not complete its request.'))
                break
            }
          } catch (error) {
            failCall(error)
          }
        },
      })
      signal.addEventListener('abort', abort, { once: true })
      const headers = new Headers(request.headers)
      headers.set(functionCallHeaders.timeout, String(Math.max(0, Math.floor(deadline - performance.now()))))
      lastDeadline = Math.max(lastDeadline, deadline)
      const publicCall = headers.get(functionCallHeaders.caller) === publicCallerHeader
      send({ kind: 'call', id, url: request.url, method: request.method, headers: [...headers], body, publicCall })
      if (publicCall) {
        const status = publicResponses.get(headers.get(functionCallHeaders.id))?.promise ?? Promise.resolve(500)
        void status.then(status => {
          if (child.connected) send({ kind: 'public-response-status', id, status })
        })
      }
      return answer.promise
    },
  }
}

// The supervisor renames an owner-written pointer into the run directory only
// after it has finished writing the immutable generation directory. An absent
// pointer leaves the artifact selected when the preview started.
export function createFunctionGenerations({ childEntry, pointer, load, initial = 1, onSandbox = async () => {}, onResult = async () => {}, log = console.error }) {
  const generations = new Map()
  const retired = new Set()
  let active
  let attempted = initial
  let lastReload = null
  let pending
  let closed = false
  let reloadError
  let interval
  let sandbox

  async function prepare(id) {
    const { functions, ...state } = await load(id)
    if (functions.length) {
      sandbox ??= resolveSandbox().then(async capability => {
        await onSandbox(capability.availability)
        return capability
      })
    }
    const capability = functions.length ? await sandbox : undefined
    if (closed) return
    const settled = await Promise.allSettled(functions.map(item => startChild(childEntry, item, retired, capability)))
    const handlers = new Map()
    for (const [index, result] of settled.entries()) {
      if (result.status === 'fulfilled') handlers.set(functions[index].name, result.value)
    }
    const error = settled.find(result => result.status === 'rejected')
    if (error || closed) {
      for (const handler of handlers.values()) handler.stop()
      if (error) throw error.reason
      return
    }
    const old = active
    active = { ...state, id, handlers, leases: 0 }
    generations.set(id, active)
    if (old) {
      // In-flight function calls keep their handlers, but no new page reads old assets.
      delete old.staticFiles
      retire(old)
    }
  }

  function retire(state) {
    if (state === active || state.leases !== 0 || !generations.delete(state.id)) return
    for (const handler of state.handlers.values()) handler.retire()
  }

  async function refreshPointer() {
    let source
    let handle
    try {
      // Check and read one open file, so the pointer cannot be replaced
      // between the two. A link is refused at open instead of followed, and
      // a pipe opens without waiting for a writer.
      handle = await open(pointer, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
      const file = await handle.stat()
      if (!file.isFile() || file.uid !== process.getuid() || (file.mode & 0o077) !== 0 || file.size > 64 * 1024) {
        report('Expected an owner-only preview function generation pointer.')
        return
      }
      source = await handle.readFile('utf8')
    } catch (error) {
      if (error.code === 'ENOENT') return
      report(error.code === 'ELOOP'
        ? 'Expected an owner-only preview function generation pointer.'
        : 'Cannot read preview function generation pointer.')
      return
    } finally {
      await handle?.close()
    }
    try {
      const manifest = JSON.parse(source)
      const { generation, error } = manifest
      if (Object.keys(manifest).some(key => key !== 'generation' && key !== 'error')
        || !Number.isSafeInteger(generation) || generation < 1) {
        throw new Error('Invalid function generation pointer.')
      }
      if (generation <= attempted) return
      attempted = generation
      if (error !== undefined) {
        if (Object.keys(error).length !== 3 || typeof error.file !== 'string' || typeof error.message !== 'string'
          || !Number.isSafeInteger(error.line) || error.line < 1) throw new Error('Invalid function build diagnostic.')
        report('serving the last good build: ' + error.file + ':' + error.line + ' ' + error.message)
        return
      }
      try {
        await prepare(generation)
      } catch (error) {
        await recordResult(true)
        throw error
      }
      lastReload = Math.floor(Date.now() / 1000)
      reloadError = undefined
      await recordResult(false)
    } catch (error) {
      report('Cannot load preview function generation ' + attempted + '. ' + error.message)
    }
  }

  async function recordResult(startupFailed) {
    if (closed) return
    try {
      await onResult({ generation: active.id, attempted, lastReload, startupFailed })
    } catch {
      log('Cannot write the function generation activation receipt.')
    }
  }

  function report(message) {
    const line = singleLogLine(message)
    if (line !== reloadError) log(line)
    reloadError = line
  }

  return {
    async start() { await prepare(initial) },
    watch() {
      interval = setInterval(() => { void this.refresh() }, 500)
      interval.unref()
    },
    refresh() {
      if (!closed) pending ??= refreshPointer().finally(() => { pending = undefined })
      return pending
    },
    current() { return active },
    get(id) { return generations.get(id) },
    hold(state) {
      state.leases++
      return () => { state.leases--; retire(state) }
    },
    warn() { if (reloadError) log(reloadError) },
    async close() {
      closed = true
      clearInterval(interval)
      for (const state of generations.values()) for (const handler of state.handlers.values()) handler.stop()
      for (const stop of retired) stop()
      await pending
    },
  }
}

export function functionGenerationDirectory(pointer, generation) {
  return join(dirname(pointer), 'generation-' + generation)
}

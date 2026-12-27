import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { reserveLoopbackPort } from '../../tests/loopback-ports.ts'

// Only tells a stopped process from a slow one. The process's own readiness or
// exit ends the wait.
export const livenessLimit = 60_000
const freshPortAttempts = 5

export class PortTakenError extends Error {}

/**
 * Runs `use` with `count` distinct free loopback ports. `use` calls `release`
 * just before it starts the process that binds them. When another process took
 * one of them first, `use` throws a `PortTakenError` and runs again on fresh
 * ports. Any other failure is the result.
 */
export async function onFreePorts(count, use) {
  for (let attempt = 1; ; attempt++) {
    const reservations = []
    const release = () => Promise.all(reservations.map(reservation => reservation.release()))
    try {
      while (reservations.length < count) reservations.push(await reserveLoopbackPort())
      return await use(reservations.map(({ port }) => port), release)
    } catch (error) {
      if (!(error instanceof PortTakenError) || attempt === freshPortAttempts) throw error
    } finally {
      await release()
    }
  }
}

/** Waits until `check` returns a true value and returns it. */
export async function eventually(check, message) {
  const deadline = performance.now() + livenessLimit
  for (;;) {
    const value = await check()
    if (value) return value
    if (performance.now() >= deadline) throw new Error(message)
    await delay(10)
  }
}

/** Starts the `run.mjs` of a built preview, as `rstack dev` does. */
export function spawnPreview(artifact, env) {
  const child = spawn(process.execPath, [join(artifact, 'run.mjs')], {
    env: { ...process.env, ...env }, stdio: ['ignore', 'ignore', 'pipe'],
  })
  const run = {
    child,
    stderr: '',
    finished: once(child, 'close'),
    async stop() {
      child.kill()
      await run.finished
    },
  }
  child.stderr.setEncoding('utf8').on('data', chunk => { run.stderr += chunk })
  return run
}

/**
 * Waits until `url` answers 2xx for a started preview. An exit before that
 * fails with the run's own message, as a `PortTakenError` when one of `ports`
 * was taken after its release. The run is stopped when this fails.
 */
export async function previewReady(run, url, ports) {
  const exit = new AbortController()
  void run.finished.then(() => exit.abort())
  const deadline = performance.now() + livenessLimit
  while (!exit.signal.aborted && performance.now() < deadline) {
    const response = await fetch(url, { signal: AbortSignal.any([exit.signal, AbortSignal.timeout(5000)]) })
      .catch(() => undefined)
    if (response?.ok) return response
    await response?.body?.cancel()
    await delay(25)
  }
  const exited = exit.signal.aborted
  const message = exited ? run.stderr.trim() : 'The preview did not become ready. ' + run.stderr.trim()
  await run.stop()
  const taken = /^listen EADDRINUSE: address already in use 127\.0\.0\.1:([0-9]+)$/mu.exec(run.stderr)
  if (exited && taken && ports.includes(Number(taken[1]))) throw new PortTakenError(message)
  throw new Error(message || 'The preview exited before it was ready.')
}

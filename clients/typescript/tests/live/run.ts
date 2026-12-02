import { spawn, type ChildProcess } from 'node:child_process'
import { existsSync, realpathSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import {
  ChildStopError,
  LiveTeardownError,
  liveProcessEnv,
  startLiveEnvironment,
  stopChildProcess,
  type LiveEnvironment,
  type StartLiveEnvironmentOptions,
} from './harness.ts'
import { liveManifestEnv } from './manifest.ts'

const here = fileURLToPath(new URL('.', import.meta.url))
const clientDir = resolve(here, '..', '..')

export interface SignalTarget {
  on(signal: 'SIGINT' | 'SIGTERM', listener: () => void): unknown
  off(signal: 'SIGINT' | 'SIGTERM', listener: () => void): unknown
}

export type RunCommandFn = (
  label: string,
  command: string,
  args: readonly string[],
  env: NodeJS.ProcessEnv,
  signal: AbortSignal,
) => Promise<boolean>

export interface RunLiveSuiteOptions {
  readonly checkBundle?: boolean
  readonly requireDeno?: boolean
  readonly startEnvironment?: (options?: StartLiveEnvironmentOptions) => Promise<LiveEnvironment>
  readonly runCommand?: RunCommandFn
  readonly resolveDeno?: (signal: AbortSignal) => Promise<string | undefined>
  readonly signalTarget?: SignalTarget
  readonly log?: (message: string) => void
  readonly errorLog?: (message: string) => void
}

function formatError(error: unknown): string {
  if (error instanceof AggregateError) {
    return `${error.message}\n${error.errors.map(item => formatError(item)).join('\n')}`
  }
  if (error instanceof Error) return error.message
  return String(error)
}

function signalExitCode(signal: NodeJS.Signals): number {
  return signal === 'SIGINT' ? 130 : 143
}

export function spawnSuiteCommand(
  label: string,
  command: string,
  args: readonly string[],
  env: NodeJS.ProcessEnv,
  signal: AbortSignal,
  log: (message: string) => void = console.log,
  errorLog: (message: string) => void = console.error,
  stopChild: (child: ChildProcess, label: string) => Promise<void> = (child, childLabel) => stopChildProcess(child, childLabel),
): Promise<boolean> {
  if (signal.aborted) return Promise.resolve(false)
  log(`\n=== Live matrix: ${label} ===`)
  return new Promise((resolvePromise, rejectPromise) => {
    const child: ChildProcess = spawn(command, args, {
      cwd: clientDir,
      env,
      stdio: 'inherit',
    })
    let settled = false
    let stopError: ChildStopError | undefined
    let stopping: Promise<void> | undefined

    const cleanup = () => {
      signal.removeEventListener('abort', onAbort)
      child.off('exit', onExit)
    }

    const settleResolve = (passed: boolean) => {
      if (settled) return
      settled = true
      cleanup()
      resolvePromise(passed)
    }

    const settleReject = (error: Error) => {
      if (settled) return
      settled = true
      cleanup()
      rejectPromise(error)
    }

    const onAbort = () => {
      if (stopping) return
      stopping = Promise.resolve().then(() => stopChild(child, label)).then(
        () => {
          settleResolve(false)
        },
        (error: unknown) => {
          stopError = error instanceof ChildStopError ? error : new ChildStopError(label, child, error)
          settleReject(stopError)
        },
      )
    }
    signal.addEventListener('abort', onAbort, { once: true })

    const finish = (passed: boolean) => {
      if (stopping) {
        void stopping.then(() => {
          if (stopError) settleReject(stopError)
          else settleResolve(passed)
        })
        return
      }
      settleResolve(passed)
    }

    const onError = (err: Error) => {
      if (settled) return
      errorLog(`${label} failed to start: ${err.message}`)
      finish(false)
    }
    const onExit = (code: number | null, exitSignal: NodeJS.Signals | null) => {
      if (settled) return
      if (exitSignal) {
        errorLog(`${label} terminated by signal ${exitSignal}`)
        finish(false)
        return
      }
      finish(code === 0)
    }

    child.on('error', onError)
    child.once('exit', onExit)
  })
}

export const DEFAULT_DENO_PROBE_TIMEOUT_MS = 5_000

export interface ResolveDenoOptions {
  readonly command?: string
  readonly timeoutMs?: number
  readonly stopChild?: (child: ChildProcess, label: string) => Promise<void>
  readonly errorLog?: (message: string) => void
}

export function resolveDenoCommand(
  signal?: AbortSignal,
  options: ResolveDenoOptions = {},
): Promise<string | undefined> {
  if (signal?.aborted) return Promise.resolve(undefined)
  const direct = options.command ?? process.env.DENO_BIN ?? 'deno'
  const timeoutMs = options.timeoutMs ?? DEFAULT_DENO_PROBE_TIMEOUT_MS
  const stopChild = options.stopChild ?? ((child, childLabel) => stopChildProcess(child, childLabel))
  const label = `deno version probe (${direct})`

  return new Promise((resolvePromise, rejectPromise) => {
    const probe = spawn(direct, ['--version'], { env: liveProcessEnv(), stdio: 'ignore' })
    let settled = false
    let stopError: ChildStopError | undefined
    let stopping: Promise<void> | undefined

    const cleanup = () => {
      clearTimeout(timer)
      signal?.removeEventListener('abort', onAbort)
      probe.off('exit', onExit)
    }

    const settleResolve = (value: string | undefined) => {
      if (settled) return
      settled = true
      cleanup()
      resolvePromise(value)
    }

    const settleReject = (error: Error) => {
      if (settled) return
      settled = true
      cleanup()
      rejectPromise(error)
    }

    const stopProbe = () => {
      if (stopping) return
      clearTimeout(timer)
      stopping = Promise.resolve().then(() => stopChild(probe, label)).then(
        () => {
          settleResolve(undefined)
        },
        (error: unknown) => {
          stopError = error instanceof ChildStopError ? error : new ChildStopError(label, probe, error)
          settleReject(stopError)
        },
      )
    }

    const onAbort = () => {
      stopProbe()
    }

    const timer = setTimeout(() => {
      options.errorLog?.(`${label} timed out after ${timeoutMs}ms; stopping probe and skipping Deno live matrix.`)
      stopProbe()
    }, timeoutMs)

    signal?.addEventListener('abort', onAbort, { once: true })

    const onError = () => {
      if (settled) return
      if (stopping) {
        void stopping.then(() => {
          if (stopError) settleReject(stopError)
          else settleResolve(undefined)
        })
        return
      }
      settleResolve(undefined)
    }

    const onExit = (code: number | null) => {
      if (settled) return
      if (stopping) {
        void stopping.then(() => {
          if (stopError) settleReject(stopError)
          else settleResolve(undefined)
        })
        return
      }
      settleResolve(code === 0 ? direct : undefined)
    }

    probe.on('error', onError)
    probe.once('exit', onExit)
  })
}

export async function runLiveSuite(options: RunLiveSuiteOptions = {}): Promise<number> {
  const log = options.log ?? console.log
  const errorLog = options.errorLog ?? console.error
  const checkBundle = options.checkBundle ?? true
  const startEnvironment = options.startEnvironment ?? startLiveEnvironment
  const runCommand = options.runCommand ?? ((label, command, args, env, signal) =>
    spawnSuiteCommand(label, command, args, env, signal, log, errorLog))
  const resolveDeno = options.resolveDeno ?? (signal => resolveDenoCommand(signal, { errorLog }))
  const signalTarget = options.signalTarget ?? process

  if (checkBundle && !existsSync(resolve(clientDir, 'dist', 'browser.js'))) {
    errorLog('clients/typescript/dist/browser.js is missing. Run `npm run build` before `npm run test:live`.')
    return 1
  }

  const shutdownController = new AbortController()
  let interruptedSignal: NodeJS.Signals | undefined

  const handleSignal = (sig: 'SIGINT' | 'SIGTERM') => {
    if (interruptedSignal) {
      errorLog(`Received ${sig} while teardown is already in progress; waiting for owned resources to stop.`)
      return
    }
    interruptedSignal = sig
    errorLog(`\nReceived ${sig}; stopping owned live test processes and fixtures...`)
    const abortError = new Error(`Interrupted by ${sig}`)
    abortError.name = 'AbortError'
    shutdownController.abort(abortError)
  }

  const onSigint = () => handleSignal('SIGINT')
  const onSigterm = () => handleSignal('SIGTERM')
  signalTarget.on('SIGINT', onSigint)
  signalTarget.on('SIGTERM', onSigterm)

  let env: LiveEnvironment | undefined
  let allPassed = true
  let teardownFailed = false
  let runnerFailure: Error | undefined

  try {
    try {
      env = await startEnvironment({ signal: shutdownController.signal })
    } catch (error) {
      errorLog(formatError(error))
      if (
        interruptedSignal
        && !(error instanceof AggregateError)
        && !(error instanceof LiveTeardownError)
        && error instanceof Error
        && error.name === 'AbortError'
      ) {
        return signalExitCode(interruptedSignal)
      }
      return 1
    }

    const sharedEnv: NodeJS.ProcessEnv = {
      ...liveProcessEnv(),
      PLAYWRIGHT_BROWSERS_PATH: process.env.PLAYWRIGHT_BROWSERS_PATH,
      [liveManifestEnv]: env.manifestPath,
    }

    if (!shutdownController.signal.aborted) {
      const nodePassed = await runCommand(
        'Node 24 (13 products)',
        process.execPath,
        ['--test', 'tests/live/products.live.test.ts'],
        sharedEnv,
        shutdownController.signal,
      )
      allPassed &&= nodePassed
    }

    if (!shutdownController.signal.aborted) {
      const deno = await resolveDeno(shutdownController.signal)
      if (deno && !shutdownController.signal.aborted) {
        const denoPassed = await runCommand(
          'Deno (13 products)',
          deno,
          [
            'test',
            '--allow-net=127.0.0.1',
            `--allow-env=${liveManifestEnv}`,
            `--allow-read=${env.manifestPath}`,
            'tests/live/deno/products.live.deno.test.ts',
          ],
          sharedEnv,
          shutdownController.signal,
        )
        allPassed &&= denoPassed
      } else if (!deno && !shutdownController.signal.aborted) {
        if (options.requireDeno) {
          errorLog('Deno is required for the full live suite. Install Deno or set DENO_BIN to a working executable.')
          allPassed = false
        } else {
          log('\n=== Live matrix: Deno ===\nSkipped: deno is not installed on PATH.')
        }
      }
    }

    if (!shutdownController.signal.aborted) {
      const browserPassed = await runCommand(
        'Chromium via Playwright (browser-supported reads and session boundaries)',
        process.execPath,
        ['--test', 'tests/live/browser.live.test.ts'],
        sharedEnv,
        shutdownController.signal,
      )
      allPassed &&= browserPassed
    }
  } catch (error) {
    allPassed = false
    runnerFailure = error instanceof Error ? error : new Error(String(error))
    if (error instanceof ChildStopError) {
      env?.recordTeardownFailure?.({
        resource: `child:${error.label}`,
        message: error.message,
      })
    }
    errorLog(`Live runner failure: ${formatError(error)}`)
  } finally {
    if (env) {
      try {
        await env.stop()
      } catch (teardownError) {
        teardownFailed = true
        errorLog(formatError(teardownError))
      }
      if (!teardownFailed && runnerFailure instanceof ChildStopError) {
        teardownFailed = true
        const fallbackTeardownError = new LiveTeardownError(
          [{ resource: `child:${runnerFailure.label}`, message: runnerFailure.message }],
          env.root,
          env.stateDir,
        )
        errorLog(formatError(fallbackTeardownError))
      }
    }
    signalTarget.off('SIGINT', onSigint)
    signalTarget.off('SIGTERM', onSigterm)
  }

  if (teardownFailed || runnerFailure) return 1
  if (interruptedSignal) return signalExitCode(interruptedSignal)
  return allPassed ? 0 : 1
}

function isMainModule(): boolean {
  const entry = process.argv[1]
  if (!entry) return false
  try {
    return realpathSync(resolve(entry)) === realpathSync(fileURLToPath(import.meta.url))
  } catch {
    return false
  }
}

if (isMainModule()) {
  const { values } = parseArgs({ options: { 'require-deno': { type: 'boolean' } } })
  process.exitCode = await runLiveSuite({ requireDeno: values['require-deno'] })
}

import { spawn, type ChildProcess } from 'node:child_process'
import { generateKeyPairSync, randomBytes } from 'node:crypto'
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { stringify } from 'yaml'
import {
  startDhis2Upstream,
  startEvidenceDefinitionsFixture,
  startLocalIssuer,
  startSessionGateway,
  type LocalIssuer,
} from './fixtures.ts'
import { fixtureOrigin } from './fixture-http.ts'
import { fetchFixtureContract } from './fixture-contract.ts'
import type { LiveManifest } from './manifest.ts'

const here = fileURLToPath(new URL('.', import.meta.url))
const clientDir = resolve(here, '..', '..')
const repoRoot = resolve(clientDir, '..', '..')
const rstackRunIdPattern = /^[0-9a-f]{32}$/u
const rstackProjectDirPattern = /^development-project-[0-9a-f]{32}$/u
const rstackProjectRunFilePattern = /^run-([0-9a-f]{32})$/u

// All resource grants for one browser sign-in must name the same subject.
const staffSubject = 'synthetic-directory-editor'

interface BinarySpec {
  readonly key: string
  readonly env: string
  readonly name: string
}

const binarySpecs: readonly BinarySpec[] = [
  { key: 'rstack', env: 'RSTACK_BIN', name: 'rstack' },
  { key: 'breg', env: 'RSTACK_BREG_BIN', name: 'breg' },
  { key: 'bregctl', env: 'RSTACK_BREGCTL_BIN', name: 'bregctl' },
  { key: 'casework', env: 'RSTACK_CASEWORK_BIN', name: 'casework' },
  { key: 'caseworkctl', env: 'RSTACK_CASEWORKCTL_BIN', name: 'caseworkctl' },
  { key: 'coordinator', env: 'RSTACK_COORDINATOR_BIN', name: 'coordinator' },
  { key: 'coordinatorctl', env: 'RSTACK_COORDINATORCTL_BIN', name: 'coordinatorctl' },
  { key: 'documents', env: 'RSTACK_DOCUMENTS_BIN', name: 'documents' },
  { key: 'documentsctl', env: 'RSTACK_DOCUMENTSCTL_BIN', name: 'documentsctl' },
  { key: 'evidence', env: 'RSTACK_EVIDENCE_BIN', name: 'evidence' },
  { key: 'evidencectl', env: 'RSTACK_EVIDENCECTL_BIN', name: 'evidencectl' },
  { key: 'messaging', env: 'RSTACK_MESSAGING_BIN', name: 'messaging' },
  { key: 'messagingctl', env: 'RSTACK_MESSAGINGCTL_BIN', name: 'messagingctl' },
  { key: 'scheduling', env: 'RSTACK_SCHEDULING_BIN', name: 'scheduling' },
  { key: 'schedulingctl', env: 'RSTACK_SCHEDULINGCTL_BIN', name: 'schedulingctl' },
  { key: 'render', env: 'RSTACK_RENDER_BIN', name: 'registry-render' },
  { key: 'discovery', env: 'RSTACK_DISCOVERY_BIN', name: 'discovery' },
  { key: 'discoveryctl', env: 'RSTACK_DISCOVERYCTL_BIN', name: 'discoveryctl' },
  { key: 'adapter', env: 'RSTACK_ADAPTER_BIN', name: 'adapter' },
  { key: 'adapterctl', env: 'RSTACK_ADAPTERCTL_BIN', name: 'adapterctl' },
  { key: 'evidenceOid4vp', env: 'RSTACK_EVIDENCE_OID4VP_BIN', name: 'evidence-oid4vp' },
  { key: 'evidenceOid4vci', env: 'RSTACK_EVIDENCE_OID4VCI_BIN', name: 'evidence-oid4vci' },
  { key: 'registryMcp', env: 'RSTACK_REGISTRY_MCP_BIN', name: 'registry-mcp' },
  { key: 'registrySession', env: 'RSTACK_REGISTRY_SESSION_BIN', name: 'registry-session' },
]

function resolveBinaries(): Record<string, string> {
  const targetRoot = process.env.CARGO_TARGET_DIR
    ? resolve(process.env.CARGO_TARGET_DIR)
    : join(repoRoot, 'target')
  const profile = process.env.RSTACK_LIVE_PROFILE ?? 'debug'
  const resolved: Record<string, string> = {}
  const missing: string[] = []
  for (const spec of binarySpecs) {
    const candidate = process.env[spec.env] ?? join(targetRoot, profile, spec.name)
    if (!existsSync(candidate)) {
      missing.push(`${spec.name} (${spec.env} or ${candidate})`)
    } else {
      resolved[spec.key] = candidate
    }
  }
  if (missing.length > 0) {
    throw new Error(`Missing product binaries for live tests:\n  - ${missing.join('\n  - ')}`)
  }
  return resolved
}

export function liveProcessEnv(): NodeJS.ProcessEnv {
  return {
    PATH: process.env.PATH,
    HOME: process.env.HOME,
    TMPDIR: process.env.TMPDIR,
    LD_LIBRARY_PATH: process.env.LD_LIBRARY_PATH,
    DYLD_LIBRARY_PATH: process.env.DYLD_LIBRARY_PATH,
  }
}

function rstackEnv(binaries: Record<string, string>, root: string, stateDir: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...liveProcessEnv(),
    HOME: root,
    DOCKER_CONFIG: join(root, '.docker'),
    REGISTRY_STACK_POSTURE: 'development',
    RSTACK_DEV_STATE_DIR: stateDir,
  }
  for (const spec of binarySpecs) {
    const value = binaries[spec.key]
    if (value) env[spec.env] = value
  }
  return env
}

async function freePort(): Promise<number> {
  const server = createServer()
  await new Promise<void>((resolveListen, rejectListen) => {
    server.once('error', rejectListen)
    server.listen(0, '127.0.0.1', () => resolveListen())
  })
  const port = (server.address() as AddressInfo).port
  await new Promise<void>(resolveClose => server.close(() => resolveClose()))
  return port
}

function writePrivateFile(path: string, content: string | Uint8Array): void {
  writeFileSync(path, content, { mode: 0o600 })
  chmodSync(path, 0o600)
}

export function writeTextAuditKey(path: string): void {
  writePrivateFile(path, randomBytes(32).toString('hex'))
}

const sessionTestDatabaseEnv = 'SESSION_TEST_DATABASE_URL'

// Session keeps its sessions in its own PostgreSQL database. The live suite
// takes a disposable test database from the environment and never passes the
// variable on to a child process.
export function sessionTestDatabaseUrl(source: NodeJS.ProcessEnv = process.env): string {
  const url = source[sessionTestDatabaseEnv]
  if (!url) {
    throw new Error(
      `Set ${sessionTestDatabaseEnv} to a disposable test PostgreSQL database on a loopback address ` +
      'for registry-session. One role runs its migrations and its runtime.',
    )
  }
  return url
}

// Writes the database URL and a raw 32-byte sealing key as private files in
// `secretsDir`, and returns the runtime file's `session` member, which names
// them by reference only.
export function writeSessionStore(secretsDir: string, databaseUrl: string): string {
  writePrivateFile(join(secretsDir, 'store-database-url'), databaseUrl)
  writePrivateFile(join(secretsDir, 'store-sealing-key'), randomBytes(32))
  return stringify({
    session: {
      store: {
        database: {
          runtimeUrlRef: 'secret:file/store-database-url',
          migrationUrlRef: 'secret:file/store-database-url',
          transport: 'loopback-plaintext',
        },
        sealingKeys: { current: { version: 1, keyRef: 'secret:file/store-sealing-key' } },
      },
    },
  })
}

type IssuerEndpoints = Pick<LocalIssuer, 'origin' | 'jwksUri'>

export function oid4vpTokenRoles(issuer: IssuerEndpoints, audience: string): string {
  const entry = {
    issuer: issuer.origin,
    audience,
    jwksSource: { type: 'uri', uri: issuer.jwksUri },
    algorithms: ['EdDSA'],
  }
  return stringify({
    applicantTokens: {
      issuers: { primary: { ...entry, allowedClients: 'unrestricted' } },
      requiredScope: 'oid4vp:session',
    },
    evidenceCredentials: {
      issuers: { primary: { ...entry, allowedClients: ['evidence'] } },
      requiredScope: 'oid4vp:read-result',
    },
  }, { aliasDuplicateObjects: false }).trimEnd()
}

export function oid4vciOffers(issuer: IssuerEndpoints, audience: string): string {
  return stringify({
    offers: {
      issuers: {
        primary: {
          issuer: issuer.origin,
          audience,
          jwksSource: { type: 'uri', uri: issuer.jwksUri },
          algorithms: ['ES256'],
          allowedClients: ['adopter-front-end'],
        },
      },
      requiredScopes: ['oid4vci:offer'],
    },
  }).trimEnd()
}

export function mcpResourceServer(issuer: IssuerEndpoints, resource: string) {
  return {
    resource,
    issuers: {
      main: {
        issuer: issuer.origin,
        audience: resource,
        allowInsecureHttp: true,
        jwksSource: { type: 'uri', uri: issuer.jwksUri },
        algorithms: ['ES256'],
        allowedClients: ['live-mcp-client'],
        maximumTokenLifetimeSeconds: 3600,
      },
    },
    requiredScopes: ['records:read'],
  }
}

function captureChildLogs(child: ChildProcess): () => string {
  const chunks: string[] = []
  const push = (chunk: Buffer) => {
    chunks.push(chunk.toString('utf8'))
    if (chunks.length > 40) chunks.shift()
  }
  child.stdout?.on('data', push)
  child.stderr?.on('data', push)
  return () => chunks.join('').slice(-2000)
}

function formatErrorMessage(error: unknown): string {
  if (error instanceof Error) return error.message
  return String(error)
}

function createAbortError(signal?: AbortSignal): Error {
  const reason = signal?.reason
  if (reason instanceof Error) return reason
  const error = new Error(typeof reason === 'string' && reason.length > 0 ? reason : 'Live environment interrupted')
  error.name = 'AbortError'
  return error
}

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) throw createAbortError(signal)
}

function waitAbortable(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return Promise.reject(createAbortError(signal))
  return new Promise<void>((resolveWait, rejectWait) => {
    const onAbort = () => {
      clearTimeout(timer)
      rejectWait(createAbortError(signal))
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      resolveWait()
    }, ms)
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

export async function waitForReady(
  url: string,
  label: string,
  child: ChildProcess,
  timeoutMs = 20_000,
  signal?: AbortSignal,
): Promise<void> {
  const logs = captureChildLogs(child)
  const deadline = performance.now() + timeoutMs
  let lastError = 'not ready'
  let spawnError: Error | undefined

  const pollController = new AbortController()
  const abortPoll = () => {
    if (!pollController.signal.aborted) pollController.abort()
  }
  const onAbort = () => abortPoll()
  const onError = (error: Error) => {
    spawnError = error
    abortPoll()
  }
  const onExit = () => abortPoll()
  const timer = setTimeout(abortPoll, timeoutMs)

  signal?.addEventListener('abort', onAbort, { once: true })
  child.on('error', onError)
  child.once('exit', onExit)

  const throwIfSpawnFailed = (): void => {
    if (spawnError) {
      throw new Error(`${label} failed to start: ${spawnError.message}`, { cause: spawnError })
    }
  }

  try {
    while (performance.now() < deadline) {
      throwIfSpawnFailed()
      throwIfAborted(signal)
      if (childHasExited(child)) {
        throw new Error(
          `${label} exited before becoming ready (code ${child.exitCode ?? 'none'}, signal ${child.signalCode ?? 'none'}):\n${logs()}`,
        )
      }
      if (child.pid === undefined) {
        // Spawn failed synchronously in libuv; yield until the async 'error' event delivers the errno.
        await waitAbortable(50, pollController.signal).catch(() => {})
        continue
      }
      try {
        const response = await fetch(url, { redirect: 'manual', signal: pollController.signal })
        if (performance.now() >= deadline) break
        if (response.ok) return
        lastError = `HTTP ${response.status}`
      } catch (error) {
        throwIfSpawnFailed()
        if (signal?.aborted) throw createAbortError(signal)
        if (childHasExited(child)) {
          throw new Error(
            `${label} exited before becoming ready (code ${child.exitCode ?? 'none'}, signal ${child.signalCode ?? 'none'}):\n${logs()}`,
          )
        }
        if (pollController.signal.aborted) break
        lastError = formatErrorMessage(error)
      }
      await waitAbortable(100, pollController.signal).catch(() => {})
    }
    throwIfSpawnFailed()
    throwIfAborted(signal)
    if (childHasExited(child)) {
      throw new Error(
        `${label} exited before becoming ready (code ${child.exitCode ?? 'none'}, signal ${child.signalCode ?? 'none'}):\n${logs()}`,
      )
    }
    throw new Error(`${label} did not become ready at ${url}: ${lastError}\n${logs()}`)
  } finally {
    clearTimeout(timer)
    abortPoll()
    signal?.removeEventListener('abort', onAbort)
    child.off('exit', onExit)
    child.off('error', onError)
    if (child.pid === undefined && !spawnError && child.listenerCount('error') === 0) {
      child.once('error', () => {})
    }
  }
}

export class ChildStopError extends Error {
  readonly label: string
  readonly child: ChildProcess

  constructor(label: string, child: ChildProcess, cause: unknown) {
    super(formatErrorMessage(cause), { cause })
    this.name = 'ChildStopError'
    this.label = label
    this.child = child
  }
}

export interface StopChildOptions {
  readonly termTimeoutMs?: number
  readonly killTimeoutMs?: number
}

function childHasExited(child: ChildProcess): boolean {
  return child.exitCode !== null || child.signalCode !== null
}

function waitForChildExit(child: ChildProcess, timeoutMs: number): Promise<boolean> {
  if (childHasExited(child)) return Promise.resolve(true)
  return new Promise<boolean>(resolveExit => {
    const onExit = () => {
      clearTimeout(timer)
      resolveExit(true)
    }
    const timer = setTimeout(() => {
      child.off('exit', onExit)
      resolveExit(childHasExited(child))
    }, timeoutMs)
    child.once('exit', onExit)
  })
}

export async function stopChildProcess(
  child: ChildProcess | undefined,
  label = 'child process',
  options: StopChildOptions = {},
): Promise<void> {
  if (!child || childHasExited(child) || child.pid === undefined) return
  const termTimeoutMs = options.termTimeoutMs ?? 5_000
  const killTimeoutMs = options.killTimeoutMs ?? 5_000

  const sendSignal = (sig: NodeJS.Signals): void => {
    try {
      const ok = child.kill(sig)
      if (!ok && !childHasExited(child)) {
        throw new Error(`kill(${sig}) returned false for ${label} (pid ${child.pid ?? 'unknown'})`)
      }
    } catch (error) {
      const code = (error as NodeJS.ErrnoException | undefined)?.code
      if (code === 'ESRCH') return
      throw new Error(`failed to send ${sig} to ${label} (pid ${child.pid ?? 'unknown'}): ${formatErrorMessage(error)}`)
    }
  }

  try {
    sendSignal('SIGTERM')
    if (await waitForChildExit(child, termTimeoutMs)) return

    sendSignal('SIGKILL')
    if (await waitForChildExit(child, killTimeoutMs)) return

    throw new Error(`${label} (pid ${child.pid ?? 'unknown'}) did not exit after SIGTERM and SIGKILL`)
  } catch (error) {
    // The failure still reports the owned PID for recovery. Release Node's
    // handles so a surviving child cannot keep the CLI alive.
    child.stdin?.destroy()
    child.stdout?.destroy()
    child.stderr?.destroy()
    child.unref()
    throw error
  }
}

export interface TeardownFailure {
  readonly resource: string
  readonly message: string
}

export class LiveTeardownError extends Error {
  readonly failures: readonly TeardownFailure[]
  readonly preservedRoot: string
  readonly stateDir: string

  constructor(failures: readonly TeardownFailure[], preservedRoot: string, stateDir: string) {
    const details = failures.map(failure => `  - ${failure.resource}: ${failure.message}`).join('\n')
    super(
      `Live fixture teardown failed (${failures.length} failure${failures.length === 1 ? '' : 's'}). `
      + `Preserved recovery state at ${preservedRoot} (RSTACK_DEV_STATE_DIR=${stateDir}):\n${details}`,
    )
    this.name = 'LiveTeardownError'
    this.failures = failures
    this.preservedRoot = preservedRoot
    this.stateDir = stateDir
  }
}

export interface DiscoveredStateDirRuns {
  readonly activeRunIds: readonly string[]
  readonly projectRunIds: readonly string[]
  readonly leftoverEntries: readonly string[]
}

export function discoverStateDirRuns(stateDir: string): DiscoveredStateDirRuns {
  if (!existsSync(stateDir)) {
    return { activeRunIds: [], projectRunIds: [], leftoverEntries: [] }
  }
  const activeRunIds: string[] = []
  const projectRunIds = new Set<string>()
  const leftoverEntries: string[] = []

  for (const entry of readdirSync(stateDir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue
    if (rstackRunIdPattern.test(entry.name)) {
      activeRunIds.push(entry.name)
      leftoverEntries.push(entry.name)
    } else if (rstackProjectDirPattern.test(entry.name)) {
      leftoverEntries.push(entry.name)
      const projectDir = join(stateDir, entry.name)
      for (const item of readdirSync(projectDir, { withFileTypes: true })) {
        if (!item.isFile()) continue
        const match = rstackProjectRunFilePattern.exec(item.name)
        if (match?.[1]) projectRunIds.add(match[1])
      }
    }
  }
  activeRunIds.sort()
  leftoverEntries.sort()
  return {
    activeRunIds,
    projectRunIds: [...projectRunIds].sort(),
    leftoverEntries,
  }
}

export interface LiveTeardownTrackerOptions {
  readonly root: string
  readonly stateDir: string
  readonly stopRun: (runId: string, options: { clean: boolean }) => Promise<void>
  readonly stopChild?: (child: ChildProcess, label: string) => Promise<void>
  readonly removeRoot?: (root: string) => void
}

export interface LiveTeardownTracker {
  addChild(label: string, child: ChildProcess): void
  removeChild(child: ChildProcess): void
  addCloser(label: string, close: () => Promise<void>): void
  recordRun(runId: string, options: { clean: boolean }): void
  recordFailure(failure: TeardownFailure): void
  stop(): Promise<void>
}

export function createLiveTeardownTracker(options: LiveTeardownTrackerOptions): LiveTeardownTracker {
  const { root, stateDir, stopRun } = options
  const stopChild = options.stopChild ?? ((child, label) => stopChildProcess(child, label))
  const removeRoot = options.removeRoot ?? (dir => rmSync(dir, { recursive: true, force: true }))

  const children: Array<{ label: string; child: ChildProcess }> = []
  const closers: Array<{ label: string; close: () => Promise<void> }> = []
  const recordedRuns: Array<{ runId: string; clean: boolean }> = []
  const recordedFailures: TeardownFailure[] = []
  let stopPromise: Promise<void> | undefined

  const stopOnce = async (): Promise<void> => {
    const failures: TeardownFailure[] = [...recordedFailures]

    for (const entry of [...children].reverse()) {
      try {
        await stopChild(entry.child, entry.label)
      } catch (error) {
        failures.push({ resource: `child:${entry.label}`, message: formatErrorMessage(error) })
      }
    }

    for (const entry of [...closers].reverse()) {
      try {
        await entry.close()
      } catch (error) {
        failures.push({ resource: `listener:${entry.label}`, message: formatErrorMessage(error) })
      }
    }

    const attemptedRuns = new Set<string>()
    for (const run of [...recordedRuns].reverse()) {
      attemptedRuns.add(run.runId)
      try {
        await stopRun(run.runId, { clean: run.clean })
      } catch (error) {
        failures.push({
          resource: `rstack-run:${run.runId}${run.clean ? ' (--clean)' : ''}`,
          message: formatErrorMessage(error),
        })
      }
    }

    // Discover any owned runs left in this harness's isolated RSTACK_DEV_STATE_DIR
    // (for example, when `rstack dev start` failed or was interrupted before
    // returning JSON).
    let discovered: DiscoveredStateDirRuns
    try {
      discovered = discoverStateDirRuns(stateDir)
    } catch (error) {
      failures.push({
        resource: 'rstack-state',
        message: `failed to inspect ${stateDir}: ${formatErrorMessage(error)}`,
      })
      discovered = { activeRunIds: [], projectRunIds: [], leftoverEntries: [] }
    }

    const unrecordedRunIds = [...new Set([...discovered.activeRunIds, ...discovered.projectRunIds])]
      .filter(runId => !attemptedRuns.has(runId))
      .sort()
    const activeSet = new Set(discovered.activeRunIds)

    for (const runId of unrecordedRunIds) {
      if (activeSet.has(runId)) {
        try {
          await stopRun(runId, { clean: false })
        } catch (error) {
          failures.push({
            resource: `rstack-discovered-run:${runId}`,
            message: formatErrorMessage(error),
          })
        }
      }
      // Re-inspect after plain stop because an interrupted managed-DB run may
      // leave a `development-project-*` directory linked to `run-<runId>`.
      let needsClean = false
      try {
        needsClean = discoverStateDirRuns(stateDir).projectRunIds.includes(runId)
      } catch (error) {
        failures.push({
          resource: `rstack-discovered-run:${runId}`,
          message: `failed to inspect project state after stop: ${formatErrorMessage(error)}`,
        })
      }
      if (needsClean) {
        try {
          await stopRun(runId, { clean: true })
        } catch (error) {
          failures.push({
            resource: `rstack-discovered-run:${runId} (--clean)`,
            message: formatErrorMessage(error),
          })
        }
      }
    }

    // Confirm no owned run or managed-project directories remain before
    // removing the scratch root.
    try {
      const remaining = discoverStateDirRuns(stateDir)
      if (remaining.leftoverEntries.length > 0) {
        failures.push({
          resource: 'rstack-state',
          message: `incomplete stop: managed state remains in ${stateDir}: ${remaining.leftoverEntries.join(', ')}`,
        })
      }
    } catch (error) {
      failures.push({
        resource: 'rstack-state',
        message: `failed to verify cleanup in ${stateDir}: ${formatErrorMessage(error)}`,
      })
    }

    if (failures.length > 0) {
      throw new LiveTeardownError(failures, root, stateDir)
    }

    try {
      removeRoot(root)
    } catch (error) {
      throw new LiveTeardownError(
        [{ resource: 'scratch-root', message: formatErrorMessage(error) }],
        root,
        stateDir,
      )
    }
  }

  return {
    addChild(label, child) {
      if (child.listenerCount('error') === 0) {
        child.on('error', () => {})
      }
      children.push({ label, child })
    },
    removeChild(child) {
      const index = children.findIndex(entry => entry.child === child)
      if (index !== -1) children.splice(index, 1)
    },
    addCloser(label, close) {
      closers.push({ label, close })
    },
    recordRun(runId, runOptions) {
      recordedRuns.push({ runId, clean: runOptions.clean })
    },
    recordFailure(failure) {
      recordedFailures.push(failure)
    },
    stop() {
      stopPromise ??= stopOnce()
      return stopPromise
    },
  }
}

export const RSTACK_MAX_BUFFER_BYTES = 8 * 1024 * 1024

export interface RunRstackCommandOptions {
  readonly maxBufferBytes?: number
  readonly stopChild?: (child: ChildProcess, label: string) => Promise<void>
}

export async function runRstackCommand(
  rstackBin: string,
  args: readonly string[],
  env: NodeJS.ProcessEnv,
  tracker?: LiveTeardownTracker,
  signal?: AbortSignal,
  options: RunRstackCommandOptions = {},
): Promise<string> {
  throwIfAborted(signal)
  const maxBytes = options.maxBufferBytes ?? RSTACK_MAX_BUFFER_BYTES
  const stopChild = options.stopChild ?? ((child, childLabel) => stopChildProcess(child, childLabel))
  const label = `rstack ${args.join(' ')}`
  const child = spawn(rstackBin, ['--format', 'json', ...args], {
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  tracker?.addChild(label, child)

  const stdoutChunks: Buffer[] = []
  const stderrChunks: Buffer[] = []
  let stdoutBytes = 0
  let stderrBytes = 0
  let overflowStream: 'stdout' | 'stderr' | undefined
  let abortTriggered = false
  let spawnFailed = false
  let stopFailure: ChildStopError | undefined
  let stopping: Promise<void> | undefined

  try {
    return await new Promise<string>((resolvePromise, rejectPromise) => {
      let settled = false

      const cleanupListeners = () => {
        signal?.removeEventListener('abort', onAbort)
        child.off('close', onClose)
      }

      const settleResolve = (value: string) => {
        if (settled) return
        settled = true
        cleanupListeners()
        resolvePromise(value)
      }

      const settleReject = (error: unknown) => {
        if (settled) return
        settled = true
        cleanupListeners()
        rejectPromise(error)
      }

      const buildStopOutcomeError = (): Error => {
        if (stopFailure) return stopFailure
        if (abortTriggered || signal?.aborted) return createAbortError(signal)
        if (overflowStream) {
          return new Error(`${label} exceeded ${overflowStream} buffer limit (${maxBytes} bytes)`)
        }
        return new Error(`${label} was stopped unexpectedly`)
      }

      const initiateStop = (): Promise<void> => {
        if (!stopping) {
          child.stdout?.destroy()
          child.stderr?.destroy()
          stopping = Promise.resolve().then(() => stopChild(child, label)).catch(error => {
            const stopErr = error instanceof ChildStopError ? error : new ChildStopError(label, child, error)
            stopFailure = stopErr
            throw stopErr
          })
        }
        return stopping
      }

      const triggerStopAndSettle = () => {
        void initiateStop().then(
          () => settleReject(buildStopOutcomeError()),
          (error: unknown) => {
            const stopErr = error instanceof ChildStopError ? error : new ChildStopError(label, child, error)
            stopFailure = stopErr
            settleReject(stopErr)
          },
        )
      }

      const handleChunk = (stream: 'stdout' | 'stderr', chunk: Buffer | string) => {
        if (overflowStream || abortTriggered) return
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8')
        if (stream === 'stdout') {
          if (stdoutBytes + buf.byteLength > maxBytes) {
            overflowStream = 'stdout'
            triggerStopAndSettle()
            return
          }
          stdoutBytes += buf.byteLength
          stdoutChunks.push(buf)
        } else {
          if (stderrBytes + buf.byteLength > maxBytes) {
            overflowStream = 'stderr'
            triggerStopAndSettle()
            return
          }
          stderrBytes += buf.byteLength
          stderrChunks.push(buf)
        }
      }

      child.stdout?.on('data', (chunk: Buffer | string) => handleChunk('stdout', chunk))
      child.stderr?.on('data', (chunk: Buffer | string) => handleChunk('stderr', chunk))

      const onAbort = () => {
        abortTriggered = true
        triggerStopAndSettle()
      }
      signal?.addEventListener('abort', onAbort, { once: true })

      const onError = (error: Error) => {
        if (settled || stopping) return
        spawnFailed = true
        settleReject(error)
      }

      const onClose = (code: number | null, exitSignal: NodeJS.Signals | null) => {
        if (settled || stopping) return
        if (abortTriggered || signal?.aborted) {
          settleReject(createAbortError(signal))
          return
        }
        if (overflowStream) {
          settleReject(new Error(`${label} exceeded ${overflowStream} buffer limit (${maxBytes} bytes)`))
          return
        }
        const stdout = Buffer.concat(stdoutChunks).toString('utf8')
        const stderr = Buffer.concat(stderrChunks).toString('utf8')
        if (code !== 0) {
          const detail = (stderr.trim() || stdout.trim()).slice(-2000)
          settleReject(
            new Error(
              `${label} exited with code ${code ?? 'none'} (signal ${exitSignal ?? 'none'})${detail ? `:\n${detail}` : ''}`,
            ),
          )
          return
        }
        settleResolve(stdout)
      }

      child.on('error', onError)
      child.once('close', onClose)
    })
  } finally {
    if (stopFailure) {
      tracker?.removeChild(child)
      tracker?.recordFailure({
        resource: `child:${label}`,
        message: stopFailure.message,
      })
    } else if (spawnFailed || childHasExited(child)) {
      tracker?.removeChild(child)
    }
  }
}

// Allow the native stop's 60-second cleanup loop and bound lock acquisition.
export async function stopRstackRun(
  rstackBin: string,
  env: NodeJS.ProcessEnv,
  runId: string,
  { clean, timeoutMs = 75_000 }: { clean: boolean; timeoutMs?: number },
): Promise<void> {
  const args = clean ? ['dev', 'stop', runId, '--clean'] : ['dev', 'stop', runId]
  const controller = new AbortController()
  const timer = setTimeout(() => {
    controller.abort(new Error(`rstack ${args.join(' ')} timed out after ${timeoutMs}ms`))
  }, timeoutMs)
  try {
    await runRstackCommand(rstackBin, args, env, undefined, controller.signal)
  } finally {
    clearTimeout(timer)
  }
}

async function runRstackJson(
  rstackBin: string,
  args: readonly string[],
  env: NodeJS.ProcessEnv,
  tracker?: LiveTeardownTracker,
  signal?: AbortSignal,
): Promise<Record<string, unknown>> {
  const stdout = await runRstackCommand(rstackBin, args, env, tracker, signal)
  return JSON.parse(stdout.trim()) as Record<string, unknown>
}

function readBearerFromHeaderFile(path: string): string {
  const lines = readFileSync(path, 'utf8').split(/\r?\n/u)
  for (const line of lines) {
    const match = /^Authorization:\s*Bearer\s+(\S+)$/iu.exec(line.trim())
    if (match?.[1]) return match[1]
  }
  throw new Error(`No Bearer token found in header file ${path}`)
}

async function mintRstackTokens(
  rstackBin: string,
  runId: string,
  alias: string,
  env: NodeJS.ProcessEnv,
  tracker?: LiveTeardownTracker,
  signal?: AbortSignal,
): Promise<Record<string, string>> {
  const report = await runRstackJson(rstackBin, ['dev', 'token', runId, '--as', alias], env, tracker, signal) as {
    credentials?: Array<{ product: string; header_file: string }>
  }
  const tokens: Record<string, string> = {}
  for (const credential of report.credentials ?? []) {
    tokens[credential.product] = readBearerFromHeaderFile(credential.header_file)
  }
  return tokens
}

export function stageMainPlan(root: string, dhis2Origin: string): string {
  const planDir = join(root, 'plan-main')
  mkdirSync(planDir, { recursive: true })

  cpSync(join(repoRoot, 'products/breg/examples/minimal'), join(planDir, 'breg'), { recursive: true })
  cpSync(join(repoRoot, 'products/casework/examples/standalone-decision'), join(planDir, 'casework'), { recursive: true })
  cpSync(join(repoRoot, 'products/coordinator/examples/delayed-follow-up'), join(planDir, 'coordinator'), { recursive: true })
  cpSync(join(repoRoot, 'products/documents/examples/development-starter'), join(planDir, 'documents'), { recursive: true })
  cpSync(join(repoRoot, 'products/messaging/examples/starter'), join(planDir, 'messaging'), { recursive: true })
  cpSync(join(repoRoot, 'products/scheduling/examples/standalone-exact-time'), join(planDir, 'scheduling'), { recursive: true })
  cpSync(join(repoRoot, 'products/render/bundles/receipt'), join(planDir, 'render'), {
    recursive: true,
    filter: src => !src.endsWith('/SHA256SUMS') && !src.endsWith('\\SHA256SUMS'),
  })
  cpSync(join(repoRoot, 'products/discovery/examples/starter'), join(planDir, 'discovery'), { recursive: true })

  // Keep the scheduling opening window centered around today (bounded span)
  // so availability queries always find open slots regardless of calendar date.
  const formatDate = (offsetDays: number) => new Date(Date.now() + offsetDays * 86_400_000).toISOString().slice(0, 10)
  const schedulingYamlPath = join(planDir, 'scheduling', 'scheduling.yaml')
  const schedulingYaml = readFileSync(schedulingYamlPath, 'utf8')
    .replace('effectiveFrom: "2026-10-01"', `effectiveFrom: "${formatDate(-1)}"`)
    .replace('effectiveUntil: "2026-12-31"', `effectiveUntil: "${formatDate(60)}"`)
  writeFileSync(schedulingYamlPath, schedulingYaml)

  // Stage the dhis2-tracker Adapter project with sibling profile, pack, and
  // loopback runtime endpoints pointing to the synthetic DHIS2 upstream.
  const adapterDir = join(planDir, 'adapter')
  mkdirSync(adapterDir, { recursive: true })
  cpSync(join(repoRoot, 'products/adapter/examples/dhis2-tracker/project.yaml'), join(adapterDir, 'project.yaml'))
  cpSync(join(repoRoot, 'products/adapter/profiles/breg-records/profile.yaml'), join(adapterDir, 'profile.yaml'))
  cpSync(join(repoRoot, 'products/adapter/packs/dhis2-tracker/pack.yaml'), join(adapterDir, 'pack.yaml'))
  cpSync(join(repoRoot, 'products/adapter/packs/dhis2-tracker/scripts'), join(adapterDir, 'scripts'), { recursive: true })
  cpSync(join(repoRoot, 'products/adapter/packs/dhis2-tracker/schemas'), join(adapterDir, 'schemas'), { recursive: true })
  writeFileSync(join(adapterDir, 'runtime.example.yaml'), [
    'endpoints:',
    '  - endpoint: tracker',
    `    baseUrl: ${dhis2Origin}`,
    '    credential:',
    '      type: basic',
    '',
  ].join('\n'))

  // The service declares the project inventory and each role once.
  // The run derives scopes and purposes from the selected profiles.
  const service = {
    apiVersion: 'id.registrystack.org/formats/rstack/service/v1alpha1',
    kind: 'RStackService',
    products: {
      breg: { projects: { breg: { path: 'breg' } } },
      casework: { path: 'casework' },
      coordinator: { projects: { coordinator: { path: 'coordinator' } } },
      documents: { path: 'documents' },
      messaging: { path: 'messaging' },
      scheduling: { path: 'scheduling' },
      render: { path: 'render' },
      discovery: { path: 'discovery' },
      adapter: { path: 'adapter' },
    },
    roles: {
      'directory-editor': { actorKind: 'human', claims: ['jurisdiction'], accessProfiles: { breg: ['directory-editor'] } },
      'casework-administrator': { actorKind: 'human', accessProfiles: { casework: ['administrator'] } },
      'casework-staff': { actorKind: 'human', accessProfiles: { casework: ['staff'] } },
      'casework-requester': { actorKind: 'service', accessProfiles: { casework: ['requester'] } },
      'coordinator-starter': { actorKind: 'service', accessProfiles: { coordinator: ['starter-reader'] } },
      'coordinator-operations': { actorKind: 'human', accessProfiles: { coordinator: ['operations'] } },
      'documents-custodian': { actorKind: 'service', accessProfiles: { documents: ['custodian-app'] } },
      'documents-citizen': { actorKind: 'human', accessProfiles: { documents: ['citizen'] } },
      'documents-staff': { actorKind: 'human', accessProfiles: { documents: ['staff'] } },
      'documents-reader': { actorKind: 'human', accessProfiles: { documents: ['reader'] } },
      'documents-operations': { actorKind: 'human', accessProfiles: { documents: ['operations'] } },
      'messaging-case-notices': { actorKind: 'service', accessProfiles: { messaging: ['case-notices'] } },
      'messaging-operations': { actorKind: 'human', accessProfiles: { messaging: ['operations'] } },
      'scheduling-reader': { actorKind: 'service', accessProfiles: { scheduling: ['reads'] } },
      'render-caller': { actorKind: 'service', accessProfiles: { render: ['render'] } },
      'adapter-records-reader': { actorKind: 'service', accessProfiles: { adapter: ['records-reader'] } },
      'adapter-records-writer': { actorKind: 'service', accessProfiles: { adapter: ['records-writer'] } },
    },
  }

  const devPlan = {
    apiVersion: 'id.registrystack.org/formats/rstack/dev/v1alpha1',
    kind: 'RStackDev',
    issuer: 'https://identity.standalone.example.test',
    audiences: {
      breg: 'urn:example:local-directory',
      casework: 'urn:example:standalone-decision',
      coordinator: 'urn:example:coordinator',
      documents: 'urn:example:documents',
      messaging: 'urn:example:messaging',
      scheduling: 'urn:example:scheduling',
      render: 'urn:example:render',
      discovery: 'urn:example:discovery',
      adapter: 'urn:example:adapter',
    },
    people: {
      editor: {
        subject: staffSubject,
        client: 'directory-editor',
        roles: ['directory-editor'],
        claims: { breg: { jurisdiction: 'zone-a' } },
        purposes: { breg: 'directory-administration' },
      },
      'foreign-editor': {
        subject: 'synthetic-foreign-editor',
        client: 'directory-editor',
        roles: ['directory-editor'],
        claims: { breg: { jurisdiction: 'zone-b' } },
        purposes: { breg: 'directory-administration' },
      },
      administrator: {
        subject: 'administrator',
        client: 'standalone-workbench',
        roles: ['casework-administrator'],
      },
      staff: {
        subject: staffSubject,
        client: 'standalone-workbench',
        roles: ['casework-staff'],
      },
      requester: {
        subject: 'requester',
        client: 'standalone-requester',
        roles: ['casework-requester'],
      },
      'coordinator-caller': {
        subject: 'starter-reader',
        client: 'starter-reader',
        roles: ['coordinator-starter'],
      },
      'coordinator-operator': {
        subject: 'operator',
        client: 'operations-console',
        roles: ['coordinator-operations'],
      },
      custodian: {
        subject: staffSubject,
        client: 'civil-registry-app',
        roles: ['documents-custodian'],
      },
      'doc-citizen': {
        subject: 'starter-citizen',
        client: 'citizen-portal',
        roles: ['documents-citizen'],
      },
      'doc-staff': {
        subject: 'starter-staff',
        client: 'case-portal',
        roles: ['documents-staff'],
      },
      'doc-partner': {
        subject: 'starter-partner',
        client: 'partner-portal',
        roles: ['documents-reader'],
      },
      'doc-operator': {
        subject: 'starter-operations',
        client: 'operations-console',
        roles: ['documents-operations'],
      },
      'case-system': {
        subject: 'case-system',
        client: 'case-system',
        roles: ['messaging-case-notices'],
      },
      'messaging-operator': {
        subject: 'operator',
        client: 'operations-console',
        roles: ['messaging-operations'],
      },
      'scheduling-reader': {
        subject: staffSubject,
        client: 'starter-client',
        roles: ['scheduling-reader'],
      },
      'render-caller': {
        subject: 'starter-reader',
        client: 'render-client',
        roles: ['render-caller'],
      },
      'adapter-reader': {
        subject: 'adapter-reader',
        client: 'adapter-reader-client',
        roles: ['adapter-records-reader'],
      },
      'adapter-writer': {
        subject: 'adapter-writer',
        client: 'adapter-writer-client',
        roles: ['adapter-records-writer'],
      },
    },
    schemaTestPeople: {
      'directory-contact': {
        'create-contact': 'editor',
        'read-contact': 'editor',
        'conceal-contact-outside-jurisdiction': 'foreign-editor',
        'obtain-email-condition': 'editor',
        'update-contact-email': 'editor',
        'read-updated-contact': 'editor',
        'start-registration': 'editor',
        'submit-registration': 'editor',
        'await-registration': 'editor',
        'read-registered-contact': 'editor',
      },
    },
    journeyFile: 'dev-journeys.yaml',
  }

  writeFileSync(join(planDir, 'dev.yaml'), JSON.stringify(devPlan, null, 2) + '\n')
  writeFileSync(join(planDir, 'service.yaml'), JSON.stringify(service, null, 2) + '\n')
  writeFileSync(join(planDir, 'dev-journeys.yaml'), JSON.stringify({
    apiVersion: 'id.registrystack.org/formats/rstack/journeys/v1alpha1',
    kind: 'RStackJourneys',
    journeys: [{
      id: 'discovery-ready',
      steps: [{
        id: 'list-services',
        product: 'discovery',
        method: 'GET',
        path: '/v1/services',
        expect: { status: 200 },
      }],
    }],
  }, null, 2) + '\n')
  return planDir
}

function stageEvidencePlan(root: string): string {
  const planDir = join(root, 'plan-evidence')
  cpSync(join(repoRoot, 'products/evidence/examples/standalone'), planDir, { recursive: true })
  return planDir
}

export interface LiveEnvironment {
  readonly manifest: LiveManifest
  readonly manifestPath: string
  readonly root: string
  readonly stateDir: string
  recordTeardownFailure?(failure: TeardownFailure): void
  stop(): Promise<void>
}

export interface StartLiveEnvironmentOptions {
  readonly signal?: AbortSignal
}

export async function startLiveEnvironment(options: StartLiveEnvironmentOptions = {}): Promise<LiveEnvironment> {
  const signal = options.signal
  throwIfAborted(signal)
  const sessionDatabaseUrl = sessionTestDatabaseUrl()
  const binaries = resolveBinaries()
  // Canonicalize the scratch root because Registry Stack config loaders refuse
  // paths that cross symbolic links (such as /var -> /private/var on macOS).
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'rstack-ts-live-')))
  chmodSync(root, 0o700)
  const stateDir = join(root, 'rstack-state')
  mkdirSync(stateDir, { recursive: true, mode: 0o700 })
  const env = rstackEnv(binaries, root, stateDir)
  const rstackBin = binaries.rstack!

  const tracker = createLiveTeardownTracker({
    root,
    stateDir,
    stopRun: (runId, stopOptions) => stopRstackRun(rstackBin, env, runId, stopOptions),
  })

  try {
    // 1. Start the local synthetic upstream and OIDC issuer.
    throwIfAborted(signal)
    const dhis2 = await startDhis2Upstream()
    tracker.addCloser('dhis2 upstream', () => dhis2.close())

    throwIfAborted(signal)
    const issuer = await startLocalIssuer()
    tracker.addCloser('local OIDC issuer', () => issuer.close())

    // 2. Start rstack dev Run 1 (9 products sharing one managed Postgres + Mailpit).
    throwIfAborted(signal)
    const mainPlanDir = stageMainPlan(root, dhis2.origin)
    const mainReport = await runRstackJson(rstackBin, ['dev', 'start', mainPlanDir, '--ttl', '30m'], env, tracker, signal) as {
      run_id: string
      products: Record<string, string>
      database?: { mode?: string }
    }
    const mainRunId = mainReport.run_id
    const mainManagedDb = mainReport.database?.mode === 'managed'
    tracker.recordRun(mainRunId, { clean: mainManagedDb })
    const mainUrls = mainReport.products
    const adapterUrl = fixtureOrigin(mainUrls.adapter)

    // 3. Start rstack dev Run 2 (Evidence alone; needs no Docker or Postgres).
    throwIfAborted(signal)
    const evidencePlanDir = stageEvidencePlan(root)
    const evidenceReport = await runRstackJson(rstackBin, ['dev', 'start', evidencePlanDir, '--ttl', '30m'], env, tracker, signal) as {
      run_id: string
      products: Record<string, string>
    }
    const evidenceRunId = evidenceReport.run_id
    tracker.recordRun(evidenceRunId, { clean: false })
    const evidenceUrl = evidenceReport.products.evidence!

    // 4. Mint per-product tokens through `rstack dev token`.
    const editorTokens = await mintRstackTokens(rstackBin, mainRunId, 'editor', env, tracker, signal)
    const adminTokens = await mintRstackTokens(rstackBin, mainRunId, 'administrator', env, tracker, signal)
    const staffTokens = await mintRstackTokens(rstackBin, mainRunId, 'staff', env, tracker, signal)
    const requesterTokens = await mintRstackTokens(rstackBin, mainRunId, 'requester', env, tracker, signal)
    const coordinatorTokens = await mintRstackTokens(rstackBin, mainRunId, 'coordinator-caller', env, tracker, signal)
    const custodianTokens = await mintRstackTokens(rstackBin, mainRunId, 'custodian', env, tracker, signal)
    const messagingSenderTokens = await mintRstackTokens(rstackBin, mainRunId, 'case-system', env, tracker, signal)
    const messagingOperatorTokens = await mintRstackTokens(rstackBin, mainRunId, 'messaging-operator', env, tracker, signal)
    const schedulingReaderTokens = await mintRstackTokens(rstackBin, mainRunId, 'scheduling-reader', env, tracker, signal)
    const renderTokens = await mintRstackTokens(rstackBin, mainRunId, 'render-caller', env, tracker, signal)
    const adapterReaderTokens = await mintRstackTokens(rstackBin, mainRunId, 'adapter-reader', env, tracker, signal)
    const adapterWriterTokens = await mintRstackTokens(rstackBin, mainRunId, 'adapter-writer', env, tracker, signal)
    const evidenceTokens = await mintRstackTokens(rstackBin, evidenceRunId, 'caller', env, tracker, signal)

    // 5. Start evidence-oid4vp directly in development posture on loopback.
    throwIfAborted(signal)
    const oid4vpPort = await freePort()
    const oid4vpOrigin = `http://127.0.0.1:${oid4vpPort}`
    const oid4vpDir = join(root, 'oid4vp')
    const oid4vpSecrets = join(oid4vpDir, 'secrets')
    mkdirSync(oid4vpSecrets, { recursive: true, mode: 0o700 })
    const oid4vpSigningKey = generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' }) as Record<string, unknown>
    writePrivateFile(join(oid4vpSecrets, 'audit-hash-key'), randomBytes(32))
    writePrivateFile(join(oid4vpSecrets, 'did-signing.jwk.json'), JSON.stringify({
      kty: oid4vpSigningKey.kty,
      crv: oid4vpSigningKey.crv,
      alg: 'EdDSA',
      x: oid4vpSigningKey.x,
      d: oid4vpSigningKey.d,
    }))
    const oid4vpAudience = 'https://verifier.example.org'
    const oid4vpPolicy = 'national-id'
    const oid4vpConfigPath = join(oid4vpDir, 'runtime.yaml')
    writePrivateFile(oid4vpConfigPath, [
      'apiVersion: id.registrystack.org/formats/evidence/oid4vp-runtime/v1alpha1',
      'kind: EvidenceOid4vpRuntimeConfig',
      'publicBaseUrl: https://verifier.example.org',
      'listener:',
      `  bind: 127.0.0.1:${oid4vpPort}`,
      'secretProviders:',
      '  file:',
      `    root: ${oid4vpSecrets}`,
      'audit:',
      '  destination: file',
      `  path: ${join(oid4vpDir, 'audit.jsonl')}`,
      '  retentionDays: 90',
      '  hashKeyRef: secret:file/audit-hash-key',
      oid4vpTokenRoles(issuer, oid4vpAudience),
      'clientIdentifiers:',
      '  - id: verifier-did',
      '    type: decentralized-identifier',
      '    did: did:web:verifier.example.org',
      '    signingKeyRef: secret:file/did-signing.jwk.json',
      'policies:',
      `  - id: ${oid4vpPolicy}`,
      '    clientIdentifier: verifier-did',
      '    credentials:',
      '      - id: national_id',
      '        format: dc+sd-jwt',
      '        vctValues: [https://credentials.example.org/national-id]',
      '        claims:',
      '          - path: [given_name]',
      '    acceptedResponseEncryption: [A256GCM]',
      'sessions:',
      '  sessionTtlSeconds: 300',
      '  resultTtlSeconds: 1800',
      '  maximumLiveSessions: 64',
      '  maximumHeldPresentationBytes: 268435456',
      '',
    ].join('\n'))
    const oid4vpProc = spawn(
      binaries.evidenceOid4vp!,
      ['serve', '--posture', 'development', '--runtime-config', oid4vpConfigPath],
      { env, stdio: ['ignore', 'pipe', 'pipe'] },
    )
    tracker.addChild('evidence-oid4vp', oid4vpProc)
    await waitForReady(`${oid4vpOrigin}/ready`, 'evidence-oid4vp', oid4vpProc, 20_000, signal)

    // 6. Start evidence-oid4vci directly in supervised local development posture.
    throwIfAborted(signal)
    const oid4vciPort = await freePort()
    const oid4vciOrigin = `http://127.0.0.1:${oid4vciPort}`
    const evidenceDefinitions = await startEvidenceDefinitionsFixture(oid4vciOrigin)
    tracker.addCloser('evidence definitions fixture', () => evidenceDefinitions.close())

    const oid4vciDir = join(root, 'oid4vci')
    const oid4vciSecrets = join(oid4vciDir, 'secrets')
    mkdirSync(oid4vciSecrets, { recursive: true, mode: 0o700 })
    const oid4vciClientKey = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ format: 'jwk' }) as Record<string, unknown>
    writePrivateFile(join(oid4vciSecrets, 'audit-hash-key'), randomBytes(32))
    writePrivateFile(join(oid4vciSecrets, 'delivery-client.jwk.json'), JSON.stringify({
      kty: oid4vciClientKey.kty,
      crv: oid4vciClientKey.crv,
      alg: 'ES256',
      kid: 'oid4vci-client-1',
      x: oid4vciClientKey.x,
      y: oid4vciClientKey.y,
      d: oid4vciClientKey.d,
    }))
    const oid4vciConfigPath = join(oid4vciDir, 'runtime.yaml')
    writePrivateFile(oid4vciConfigPath, [
      'apiVersion: id.registrystack.org/formats/evidence/oid4vci-runtime/v1alpha1',
      'kind: EvidenceOid4vciRuntimeConfig',
      'validationMode: supervised-local-development',
      `credentialIssuer: ${oid4vciOrigin}`,
      'listener:',
      `  bind: 127.0.0.1:${oid4vciPort}`,
      'secretProviders:',
      '  file:',
      `    root: ${oid4vciSecrets}`,
      'audit:',
      '  destination: file',
      `  path: ${join(oid4vciDir, 'audit.jsonl')}`,
      '  retentionDays: 90',
      '  hashKeyRef: secret:file/audit-hash-key',
      'evidence:',
      `  baseUrl: ${evidenceDefinitions.origin}`,
      'tokenClient:',
      `  tokenEndpoint: ${issuer.tokenEndpoint}`,
      '  clientId: evidence-oid4vci',
      '  privateKeyRef: secret:file/delivery-client.jwk.json',
      `  clientAssertionAudience: ${issuer.origin}`,
      '  resource: urn:example:oid4vci-evidence',
      oid4vciOffers(issuer, oid4vciOrigin),
      'store:',
      '  maximumOffers: 256',
      '',
    ].join('\n'))
    const oid4vciProc = spawn(
      binaries.evidenceOid4vci!,
      ['serve', '--posture', 'development', '--runtime-config', oid4vciConfigPath],
      { env, stdio: ['ignore', 'pipe', 'pipe'] },
    )
    tracker.addChild('evidence-oid4vci', oid4vciProc)
    await waitForReady(`${oid4vciOrigin}/ready`, 'evidence-oid4vci', oid4vciProc, 20_000, signal)

    // 7. Export the live Adapter's effective contract and start registry-mcp
    //    against the running Adapter binary.
    throwIfAborted(signal)
    const contractDocument = await fetchFixtureContract(adapterUrl, adapterReaderTokens.adapter!, signal)
    const mcpPort = await freePort()
    const mcpOrigin = `http://127.0.0.1:${mcpPort}`
    const mcpResource = `${mcpOrigin}/mcp`
    const mcpDir = join(root, 'mcp')
    const mcpSecrets = join(mcpDir, 'secrets')
    mkdirSync(mcpSecrets, { recursive: true, mode: 0o700 })
    writeTextAuditKey(join(mcpSecrets, 'audit-key'))
    writePrivateFile(join(mcpSecrets, 'adapter-token'), adapterReaderTokens.adapter!)
    const contractFilePath = join(mcpDir, 'adapter-contract.json')
    writePrivateFile(contractFilePath, contractDocument.bytes)
    const mcpConfigPath = join(mcpDir, 'runtime.json')
    const mcpToolName = 'get_person'
    writePrivateFile(mcpConfigPath, JSON.stringify({
      apiVersion: 'id.registrystack.org/formats/platform/mcp-runtime/v1alpha1',
      kind: 'PlatformMcpRuntimeConfig',
      name: 'Live TypeScript client verification gateway',
      logLevel: 'info',
      listener: {
        bind: `127.0.0.1:${mcpPort}`,
        tlsTermination: 'loopback-plaintext',
      },
      secretProviders: { file: { root: mcpSecrets } },
      resourceServer: mcpResourceServer(issuer, mcpResource),
      audit: {
        hashKeyRef: 'secret:file/audit-key',
        destination: 'file',
        path: join(mcpDir, 'audit.jsonl'),
        retentionDays: 90,
      },
      rateLimits: {
        perPrincipal: { requestsPerMinute: 600, burst: 100 },
        perClient: { requestsPerMinute: 600, burst: 100 },
      },
      bindings: [{
        name: 'live-adapter',
        tools: [mcpToolName, 'search_persons'],
        provider: {
          type: 'adapter',
          baseUrl: `${adapterUrl}/`,
          contractFile: contractFilePath,
          contractDigest: contractDocument.digest,
          dataClass: 'non-personal',
          audience: 'urn:example:adapter',
          machineTokenRef: 'secret:file/adapter-token',
          operations: {
            [mcpToolName]: {
              operation: 'records-get.person',
              description: 'Read one configured record through the live Adapter.',
            },
            search_persons: {
              operation: 'records-search.person',
              description: 'Search configured records through the live Adapter.',
            },
          },
        },
      }],
    }, null, 2))
    const mcpProc = spawn(
      binaries.registryMcp!,
      ['--runtime-config', mcpConfigPath, '--posture', 'development', 'serve'],
      { env, stdio: ['ignore', 'pipe', 'pipe'] },
    )
    tracker.addChild('registry-mcp', mcpProc)
    await waitForReady(`${mcpOrigin}/ready`, 'registry-mcp', mcpProc, 20_000, signal)

    // 8. Start registry-session and the same-origin loopback browser gateway
    //    for browser-supported products only.
    throwIfAborted(signal)
    const sessionPublicPort = await freePort()
    const sessionCheckPort = await freePort()
    const gateway = await startSessionGateway({
      distDir: join(clientDir, 'dist'),
      livePagePath: join(here, 'browser-live.html'),
      sessionPublicOrigin: `http://127.0.0.1:${sessionPublicPort}`,
      sessionCheckOrigin: `http://127.0.0.1:${sessionCheckPort}`,
      upstreams: {
        '/api/breg': mainUrls.breg!,
        '/api/casework': mainUrls.casework!,
        '/api/documents': mainUrls.documents!,
        '/api/scheduling': mainUrls.scheduling!,
        '/api/evidence': evidenceUrl,
      },
      anonymousUpstreams: {
        '/api/discovery': mainUrls.discovery!,
      },
    })
    tracker.addCloser('session gateway', () => gateway.close())

    const staffClientSecret = randomBytes(24).toString('base64url')
    const evidenceClientSecret = randomBytes(24).toString('base64url')
    issuer.registerSessionClient('live-browser-staff', staffClientSecret, `${gateway.origin}/session/callback`, staffSubject)
    issuer.registerSessionClient('live-browser-evidence', evidenceClientSecret, `${gateway.origin}/session/callback`,
      'urn:registrystack:evidence:local:client:example-caller')
    issuer.registerResourceToken('urn:example:local-directory', editorTokens.breg!)
    issuer.registerResourceToken('urn:example:standalone-decision', staffTokens.casework!)
    issuer.registerResourceToken('urn:example:documents', custodianTokens.documents!)
    issuer.registerResourceToken('urn:example:scheduling', schedulingReaderTokens.scheduling!)
    issuer.registerResourceToken('urn:example:resource:standalone-evidence', evidenceTokens.evidence!)

    const sessionDir = join(root, 'session')
    const sessionSecrets = join(sessionDir, 'secrets')
    const sessionAuditDir = join(sessionDir, 'audit')
    mkdirSync(sessionSecrets, { recursive: true, mode: 0o700 })
    mkdirSync(sessionAuditDir, { recursive: true, mode: 0o700 })
    writePrivateFile(join(sessionSecrets, 'staff-secret'), staffClientSecret)
    writePrivateFile(join(sessionSecrets, 'evidence-secret'), evidenceClientSecret)
    writeTextAuditKey(join(sessionSecrets, 'audit-key'))
    const sessionConfigPath = join(sessionDir, 'runtime.yaml')
    writePrivateFile(sessionConfigPath, [
      'apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1',
      'kind: PlatformSessionRuntimeConfig',
      'listener:',
      `  bind: "127.0.0.1:${sessionPublicPort}"`,
      '  tlsTermination: development-loopback',
      `checkListener: "127.0.0.1:${sessionCheckPort}"`,
      `publicOrigin: ${gateway.origin}`,
      'secretProviders:',
      '  file:',
      `    root: ${sessionSecrets}`,
      'issuer:',
      `  id: ${issuer.origin}`,
      `  authorization: ${issuer.authorizeEndpoint}`,
      `  endSession: ${issuer.endSessionEndpoint}`,
      `  token: ${issuer.tokenEndpoint}`,
      `  revocation: ${issuer.revocationEndpoint}`,
      `  jwks: ${issuer.jwksUri}`,
      'personAudience: urn:example:local-directory',
      'modules:',
      '  - id: breg',
      '    product: breg',
      '    prefix: /api/breg/',
      '    audience: person',
      '    signIns: [staff]',
      '  - id: casework',
      '    prefix: /api/casework/',
      '    audience: urn:example:standalone-decision',
      '    signIns: [staff]',
      '  - id: documents',
      '    prefix: /api/documents/',
      '    audience: urn:example:documents',
      '    signIns: [staff]',
      '  - id: scheduling',
      '    prefix: /api/scheduling/',
      '    audience: urn:example:scheduling',
      '    signIns: [staff]',
      '  - id: evidence',
      '    prefix: /api/evidence/',
      '    audience: urn:example:resource:standalone-evidence',
      '    signIns: [evidence]',
      'pages:',
      '  - prefix: /staff/',
      '    signIn: staff',
      '  - prefix: /evidence/',
      '    signIn: evidence',
      'signIns:',
      '  staff:',
      '    clientId: live-browser-staff',
      '    clientSecretRef: secret:file/staff-secret',
      '    scopes: [registry:directory:write, casework:staff, documents:custody, scheduling:read]',
      '  evidence:',
      '    clientId: live-browser-evidence',
      '    clientSecretRef: secret:file/evidence-secret',
      '    scopes: [evidence:request]',
      'audit:',
      '  hashKeyRef: secret:file/audit-key',
      `  path: ${join(sessionAuditDir, 'audit.jsonl')}`,
      '  retentionDays: 90',
      writeSessionStore(sessionSecrets, sessionDatabaseUrl),
    ].join('\n'))
    const sessionProc = spawn(
      binaries.registrySession!,
      ['--runtime-config', sessionConfigPath, '--posture', 'development'],
      { env, stdio: ['ignore', 'pipe', 'pipe'] },
    )
    tracker.addChild('registry-session', sessionProc)
    await waitForReady(`http://127.0.0.1:${sessionCheckPort}/readyz`, 'registry-session', sessionProc, 20_000, signal)

    // 9. Mint standalone tokens for OID4VP, OID4VCI, and Registry MCP.
    const now = Math.floor(Date.now() / 1000)
    const oid4vpApplicant = issuer.mintEd25519Token({
      sub: 'live-oid4vp-applicant',
      aud: oid4vpAudience,
      azp: 'portal-client',
      client_id: 'portal-client',
      scope: 'oid4vp:session',
      iat: now,
      exp: now + 300,
      jti: randomBytes(16).toString('hex'),
      registry_posture: 'development',
    })
    const oid4vciOfferer = issuer.mintEs256Token({
      sub: 'live-oid4vci-offerer',
      aud: oid4vciOrigin,
      azp: 'adopter-front-end',
      client_id: 'adopter-front-end',
      scope: 'oid4vci:offer',
      iat: now,
      exp: now + 300,
      jti: randomBytes(16).toString('hex'),
      registry_posture: 'development',
    })
    const mcpCaller = issuer.mintEs256Token({
      sub: 'live-mcp-caller',
      aud: mcpResource,
      azp: 'live-mcp-client',
      client_id: 'live-mcp-client',
      scope: 'records:read',
      iat: now,
      exp: now + 300,
      jti: randomBytes(16).toString('hex'),
      registry_posture: 'development',
    })

    const manifest: LiveManifest = {
      products: {
        breg: mainUrls.breg!,
        casework: mainUrls.casework!,
        coordinator: mainUrls.coordinator!,
        documents: mainUrls.documents!,
        evidence: evidenceUrl,
        messaging: mainUrls.messaging!,
        scheduling: mainUrls.scheduling!,
        render: mainUrls.render!,
        discovery: mainUrls.discovery!,
        adapter: adapterUrl,
        evidenceOid4vp: oid4vpOrigin,
        evidenceOid4vci: oid4vciOrigin,
        registryMcp: mcpOrigin,
      },
      tokens: {
        bregEditor: editorTokens.breg!,
        caseworkAdmin: adminTokens.casework!,
        caseworkStaff: staffTokens.casework!,
        caseworkRequester: requesterTokens.casework!,
        coordinatorCaller: coordinatorTokens.coordinator!,
        documentsCustodian: custodianTokens.documents!,
        evidenceCaller: evidenceTokens.evidence!,
        messagingSender: messagingSenderTokens.messaging!,
        messagingOperator: messagingOperatorTokens.messaging!,
        schedulingReader: schedulingReaderTokens.scheduling!,
        renderCaller: renderTokens.render!,
        adapterReader: adapterReaderTokens.adapter!,
        adapterWriter: adapterWriterTokens.adapter!,
        oid4vpApplicant,
        oid4vciOfferer,
        mcpCaller,
      },
      adapter: {
        upstreamOrigin: dhis2.origin,
        contractDigest: contractDocument.digest,
        personRecordId: 'EeBJ3Sn9uLg',
      },
      browser: {
        gatewayOrigin: gateway.origin,
        staffPageUrl: `${gateway.origin}/staff/`,
        signInUrl: `${gateway.origin}/session/sign-in?return=%2Fstaff%2F`,
        evidencePageUrl: `${gateway.origin}/evidence/`,
        evidenceSignInUrl: `${gateway.origin}/session/sign-in?return=%2Fevidence%2F`,
        crossOriginBregUrl: mainUrls.breg!,
      },
      metadata: {
        issuer: 'https://identity.standalone.example.test',
        caseworkStaffSubject: 'staff',
        coordinatorWorkflow: 'delayed-follow-up',
        renderDocumentType: 'receipt',
        oid4vpPolicy,
        oid4vciConfigurationId: evidenceDefinitions.configurationId,
        mcpToolName,
      },
    }

    const manifestPath = join(root, 'live-manifest.json')
    writePrivateFile(manifestPath, JSON.stringify(manifest))
    throwIfAborted(signal)
    return {
      manifest,
      manifestPath,
      root,
      stateDir,
      recordTeardownFailure: failure => tracker.recordFailure(failure),
      stop: () => tracker.stop(),
    }
  } catch (error) {
    try {
      await tracker.stop()
    } catch (teardownError) {
      throw new AggregateError(
        [error, teardownError],
        `Live environment startup failed and teardown also failed:\n  startup: ${formatErrorMessage(error)}\n  teardown: ${formatErrorMessage(teardownError)}`,
      )
    }
    throw error
  }
}

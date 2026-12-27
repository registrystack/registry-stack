import assert from 'node:assert/strict'
import { spawn, type ChildProcess } from 'node:child_process'
import { EventEmitter, once } from 'node:events'
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import {
  ChildStopError,
  LiveTeardownError,
  RSTACK_MAX_BUFFER_BYTES,
  createLiveTeardownTracker,
  runRstackCommand,
  stopChildProcess,
  stopRstackRun,
  waitForReady,
  type LiveEnvironment,
} from './live/harness.ts'
import type { LiveManifest } from './live/manifest.ts'
import { resolveDenoCommand, runLiveSuite, spawnSuiteCommand } from './live/run.ts'

const runIdA = '11111111111111111111111111111111'
const runIdB = '22222222222222222222222222222222'
const projectKey = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'

const surviveTerminationScript = [
  'const fs = require("node:fs")',
  'process.on("SIGTERM", () => {})',
  'fs.writeFileSync(process.argv[1], "ready")',
  'setTimeout(() => {}, 15_000)',
].join('\n')

function makeScratch(): { root: string; stateDir: string } {
  const root = mkdtempSync(join(tmpdir(), 'rstack-ts-teardown-test-'))
  const stateDir = join(root, 'rstack-state')
  mkdirSync(stateDir, { recursive: true, mode: 0o700 })
  return { root, stateDir }
}

async function startLoopbackServer(): Promise<{ close: () => Promise<void>; isListening: () => boolean }> {
  const server = createServer((_req, res) => {
    res.statusCode = 200
    res.end('ok')
  })
  await new Promise<void>((resolveListen, rejectListen) => {
    server.once('error', rejectListen)
    server.listen(0, '127.0.0.1', () => resolveListen())
  })
  return {
    isListening: () => server.listening,
    close: () => {
      if (!server.listening) return Promise.resolve()
      return withWitnessDeadline(new Promise<void>((resolveClose, rejectClose) => {
        server.close(error => (error ? rejectClose(error) : resolveClose()))
      }), 'loopback listener to close')
    },
  }
}

test('teardown succeeds cleanly, stops owned resources in reverse order, removes scratch root, and is idempotent', async () => {
  const { root, stateDir } = makeScratch()
  const events: string[] = []
  try {
    mkdirSync(join(stateDir, runIdA), { recursive: true })
    mkdirSync(join(stateDir, runIdB), { recursive: true })
    mkdirSync(join(stateDir, `development-project-${projectKey}`), { recursive: true })
    writeFileSync(join(stateDir, `development-project-${projectKey}`, `run-${runIdA}`), projectKey)
    // A stray project lock file is normal after clean rstack dev stop and must
    // not be treated as leftover managed state.
    writeFileSync(join(stateDir, `development-project-${projectKey}.lock`), '')

    const child = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 15_000)'], { stdio: 'ignore' })
    const server = await startLoopbackServer()

    const tracker = createLiveTeardownTracker({
      root,
      stateDir,
      stopRun: async (runId, { clean }) => {
        events.push(`run:${runId}:clean=${clean}`)
        rmSync(join(stateDir, runId), { recursive: true, force: true })
        if (clean) {
          rmSync(join(stateDir, `development-project-${projectKey}`), { recursive: true, force: true })
        }
      },
    })
    tracker.addChild('sleep-child', child)
    tracker.addCloser('loopback-server', async () => {
      await server.close()
      events.push('listener:loopback-server')
    })
    tracker.recordRun(runIdA, { clean: true })
    tracker.recordRun(runIdB, { clean: false })

    await tracker.stop()
    // Second call is idempotent and does not re-run stops.
    await tracker.stop()

    assert.ok(child.exitCode !== null || child.signalCode !== null, 'Owned child process must have exited')
    assert.equal(server.isListening(), false, 'Owned loopback listener must be closed')
    assert.deepEqual(events, [
      'listener:loopback-server',
      `run:${runIdB}:clean=false`,
      `run:${runIdA}:clean=true`,
    ])
    assert.equal(existsSync(root), false, 'Scratch root must be removed after clean teardown')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('teardown surfaces child, listener, and runner failures and preserves recovery state', async () => {
  const { root, stateDir } = makeScratch()
  const stopped: string[] = []
  try {
    mkdirSync(join(stateDir, runIdA), { recursive: true })
    writeFileSync(join(stateDir, runIdA, 'supervisor.log'), 'diagnostic log')

    const healthyChild = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 15_000)'], { stdio: 'ignore' })
    const stuckChild = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 15_000)'], { stdio: 'ignore' })

    const tracker = createLiveTeardownTracker({
      root,
      stateDir,
      stopChild: async (child, label) => {
        if (label === 'stuck-child') {
          await stopChildProcess(child, label)
          throw new Error('simulated child stop refusal')
        }
        await stopChildProcess(child, label)
        stopped.push(`child:${label}`)
      },
      stopRun: async (runId, { clean }) => {
        stopped.push(`run:${runId}:clean=${clean}`)
        throw new Error('rstack dev stop exited with code 1: supervisor lost')
      },
    })

    tracker.addChild('healthy-child', healthyChild)
    tracker.addChild('stuck-child', stuckChild)
    tracker.addCloser('failing-listener', async () => {
      throw new Error('socket close failed')
    })
    tracker.addCloser('healthy-listener', async () => {
      stopped.push('listener:healthy-listener')
    })
    tracker.recordRun(runIdA, { clean: true })

    let caught: unknown
    try {
      await tracker.stop()
    } catch (error) {
      caught = error
    }

    assert.ok(caught instanceof LiveTeardownError, `Expected LiveTeardownError, got ${String(caught)}`)
    assert.equal(caught.preservedRoot, root)
    assert.equal(caught.stateDir, stateDir)
    assert.ok(caught.message.includes(root), 'Error message must name preserved recovery root')
    assert.ok(caught.message.includes(`RSTACK_DEV_STATE_DIR=${stateDir}`), 'Error message must name RSTACK_DEV_STATE_DIR')

    const resources = caught.failures.map(item => item.resource)
    assert.ok(resources.includes('child:stuck-child'))
    assert.ok(resources.includes('listener:failing-listener'))
    assert.ok(resources.includes(`rstack-run:${runIdA} (--clean)`))
    assert.ok(resources.includes('rstack-state'), 'Must also report remaining stateDir entry')

    // All remaining owned resources were still attempted despite earlier failures.
    assert.deepEqual(stopped, [
      'child:healthy-child',
      'listener:healthy-listener',
      `run:${runIdA}:clean=true`,
    ])
    assert.equal(existsSync(root), true, 'Scratch root must be preserved on teardown failure')
    assert.equal(existsSync(join(stateDir, runIdA, 'supervisor.log')), true, 'Recovery state inside stateDir must stay intact')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('teardown flags incomplete stop when managed state remains after stopRun resolves', async () => {
  const { root, stateDir } = makeScratch()
  try {
    mkdirSync(join(stateDir, `development-project-${projectKey}`), { recursive: true })
    writeFileSync(join(stateDir, `development-project-${projectKey}`, `run-${runIdA}`), projectKey)

    const tracker = createLiveTeardownTracker({
      root,
      stateDir,
      stopRun: async () => {
        // Simulate an incomplete stop that returns 0 without removing managed project state.
      },
    })
    tracker.recordRun(runIdA, { clean: true })

    await assert.rejects(
      () => tracker.stop(),
      (error: unknown) => {
        assert.ok(error instanceof LiveTeardownError)
        assert.equal(error.failures.length, 1)
        assert.equal(error.failures[0]?.resource, 'rstack-state')
        assert.match(error.failures[0]?.message ?? '', new RegExp(`development-project-${projectKey}`))
        return true
      },
    )
    assert.equal(existsSync(join(stateDir, `development-project-${projectKey}`)), true)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('teardown discovers unrecorded partial-start runs in isolated stateDir and cleans managed project state', async () => {
  const { root, stateDir } = makeScratch()
  const calls: Array<{ runId: string; clean: boolean }> = []
  try {
    // Simulate `rstack dev start` interrupted before returning JSON: run dir
    // and managed project dir exist in stateDir, but recordRun was never called.
    mkdirSync(join(stateDir, runIdB), { recursive: true })
    mkdirSync(join(stateDir, `development-project-${projectKey}`), { recursive: true })
    writeFileSync(join(stateDir, `development-project-${projectKey}`, `run-${runIdB}`), projectKey)

    const tracker = createLiveTeardownTracker({
      root,
      stateDir,
      stopRun: async (runId, { clean }) => {
        calls.push({ runId, clean })
        if (!clean) {
          rmSync(join(stateDir, runId), { recursive: true, force: true })
        } else {
          rmSync(join(stateDir, `development-project-${projectKey}`), { recursive: true, force: true })
        }
      },
    })

    await tracker.stop()

    assert.deepEqual(calls, [
      { runId: runIdB, clean: false },
      { runId: runIdB, clean: true },
    ])
    assert.equal(existsSync(root), false, 'Scratch root must be removed once discovered state is cleanly stopped')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('stopChildProcess escalates to SIGKILL when a child ignores SIGTERM and handles already-signaled children', async () => {
  const already = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 15_000)'], { stdio: 'ignore' })
  try {
    const exited = once(already, 'exit')
    assert.ok(already.kill('SIGTERM'))
    await withWitnessDeadline(exited, 'already-signaled witness to exit')
    assert.equal(already.exitCode, null)
    assert.equal(already.signalCode, 'SIGTERM')

    // Must return immediately without hanging even though exitCode is null.
    await withWitnessDeadline(
      stopChildProcess(already, 'already-signaled', { termTimeoutMs: 10_000, killTimeoutMs: 10_000 }),
      'stop of already-signaled witness',
    )
  } finally {
    await forceKillWitness(already)
  }

  // Child that ignores SIGTERM must be terminated via SIGKILL after termTimeoutMs.
  const stubborn = spawn(
    process.execPath,
    ['-e', 'process.on("SIGTERM", () => {}); console.log("ready"); setTimeout(() => {}, 15_000)'],
    { stdio: ['ignore', 'pipe', 'ignore'] },
  )
  try {
    await withWitnessDeadline(once(stubborn.stdout!, 'data'), 'stubborn witness startup')
    await withWitnessDeadline(
      stopChildProcess(stubborn, 'stubborn-child', { termTimeoutMs: 100, killTimeoutMs: 10_000 }),
      'stop of stubborn witness',
    )
    assert.equal(stubborn.signalCode, 'SIGKILL')
  } finally {
    await forceKillWitness(stubborn)
  }

  const survivor = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 15_000)'], {
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  const realKill = survivor.kill.bind(survivor)
  try {
    survivor.kill = () => true
    await assert.rejects(
      withWitnessDeadline(
        stopChildProcess(survivor, 'surviving fixture', { termTimeoutMs: 30, killTimeoutMs: 30 }),
        'stop of surviving fixture witness',
      ),
      /surviving fixture \(pid \d+\) did not exit after SIGTERM and SIGKILL/,
    )
    assert.ok(survivor.pid && witnessIsAlive(survivor.pid), 'The fixture must still be running')
    assert.ok(survivor.stdout?.destroyed && survivor.stderr?.destroyed, 'The fixture pipes must be released')
  } finally {
    await forceKillWitness(survivor, realKill)
  }
})

test('runLiveSuite requires Deno when requested while preserving the optional local run', async () => {
  const { root, stateDir } = makeScratch()
  try {
    for (const [requireDeno, deno, expectedExit] of [
      [false, undefined, 0],
      [true, undefined, 1],
      [true, 'deno', 0],
    ] as const) {
      const testFiles: string[] = []
      const errors: string[] = []
      const logs: string[] = []
      let stops = 0
      const exitCode = await runLiveSuite({
        checkBundle: false,
        requireDeno,
        signalTarget: new EventEmitter(),
        log: message => logs.push(message),
        errorLog: message => errors.push(message),
        resolveDeno: async () => deno,
        runCommand: async (_label, _command, args) => {
          testFiles.push(args.at(-1)!)
          return true
        },
        startEnvironment: async () => ({
          manifest: {} as LiveManifest,
          manifestPath: join(root, 'live-manifest.json'),
          root,
          stateDir,
          stop: async () => { stops += 1 },
        }),
      })

      assert.equal(exitCode, expectedExit)
      const expectedFiles = ['tests/live/products.live.test.ts']
      if (deno) expectedFiles.push('tests/live/deno/products.live.deno.test.ts')
      expectedFiles.push('tests/live/browser.live.test.ts')
      assert.deepEqual(testFiles, expectedFiles)
      assert.equal(stops, 1)
      assert.equal(errors.some(message => message.includes('Deno is required')), expectedExit === 1)
      assert.equal(logs.some(message => message.includes('Skipped: deno')), !deno && !requireDeno)
    }
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('runLiveSuite reports teardown failure visibly and exits non-zero even when all test matrices pass', async () => {
  const { root, stateDir } = makeScratch()
  const errors: string[] = []
  const fakeTarget = new EventEmitter()
  try {
    const exitCode = await runLiveSuite({
      checkBundle: false,
      signalTarget: fakeTarget,
      log: () => {},
      errorLog: message => errors.push(message),
      resolveDeno: async () => undefined,
      runCommand: async () => true,
      startEnvironment: async () => ({
        manifest: {} as LiveManifest,
        manifestPath: join(root, 'live-manifest.json'),
        root,
        stateDir,
        stop: async () => {
          throw new LiveTeardownError(
            [{ resource: `rstack-run:${runIdA} (--clean)`, message: 'stop failed' }],
            root,
            stateDir,
          )
        },
      }),
    })

    assert.equal(exitCode, 1)
    assert.ok(errors.some(line => line.includes('Live fixture teardown failed') && line.includes(root)))
    assert.equal(fakeTarget.listenerCount('SIGINT'), 0)
    assert.equal(fakeTarget.listenerCount('SIGTERM'), 0)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('runLiveSuite handles SIGINT during an owned child command, stops fixtures once, and exits 130', async () => {
  const { root, stateDir } = makeScratch()
  const errors: string[] = []
  const fakeTarget = new EventEmitter()
  let stopCount = 0
  const commandsStarted: string[] = []
  try {
    const exitCode = await runLiveSuite({
      checkBundle: false,
      signalTarget: fakeTarget,
      log: () => {},
      errorLog: message => errors.push(message),
      resolveDeno: async () => 'deno',
      startEnvironment: async () => ({
        manifest: {} as LiveManifest,
        manifestPath: join(root, 'live-manifest.json'),
        root,
        stateDir,
        stop: async () => {
          stopCount += 1
        },
      }),
      runCommand: (label, _command, _args, env, signal) => {
        commandsStarted.push(label)
        // Spawn a real owned child that waits until interrupted, then trigger SIGINT.
        const promise = spawnSuiteCommand(
          label,
          process.execPath,
          ['-e', 'setTimeout(() => {}, 15_000)'],
          env,
          signal,
          () => {},
          message => errors.push(message),
        )
        setTimeout(() => fakeTarget.emit('SIGINT'), 50)
        return promise
      },
    })

    assert.equal(exitCode, 130)
    assert.equal(stopCount, 1, 'env.stop() must run exactly once on interruption')
    assert.deepEqual(commandsStarted, ['Node 24 (13 products)'], 'Subsequent suites must not start after interruption')
    assert.ok(errors.some(line => line.includes('Received SIGINT')))
    assert.equal(fakeTarget.listenerCount('SIGINT'), 0)
    assert.equal(fakeTarget.listenerCount('SIGTERM'), 0)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('runLiveSuite exits 1 and surfaces LiveTeardownError when interruption teardown fails', async () => {
  const { root, stateDir } = makeScratch()
  const errors: string[] = []
  const fakeTarget = new EventEmitter()
  try {
    const exitCode = await runLiveSuite({
      checkBundle: false,
      signalTarget: fakeTarget,
      log: () => {},
      errorLog: message => errors.push(message),
      startEnvironment: async () => ({
        manifest: {} as LiveManifest,
        manifestPath: join(root, 'live-manifest.json'),
        root,
        stateDir,
        stop: async () => {
          throw new LiveTeardownError(
            [{ resource: `rstack-run:${runIdA}`, message: 'stop timed out' }],
            root,
            stateDir,
          )
        },
      }),
      runCommand: (label, _command, _args, env, signal) => {
        const promise = spawnSuiteCommand(
          label,
          process.execPath,
          ['-e', 'setTimeout(() => {}, 15_000)'],
          env,
          signal,
          () => {},
          message => errors.push(message),
        )
        setTimeout(() => fakeTarget.emit('SIGINT'), 50)
        return promise
      },
    })

    assert.equal(exitCode, 1)
    assert.ok(errors.some(line => line.includes('Received SIGINT')))
    assert.ok(errors.some(line => line.includes('Live fixture teardown failed') && line.includes(root)))
    assert.equal(existsSync(root), true)
    assert.equal(fakeTarget.listenerCount('SIGINT'), 0)
    assert.equal(fakeTarget.listenerCount('SIGTERM'), 0)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('runLiveSuite aborts in-flight startup on SIGTERM and exits 143 on clean abort or 1 on teardown failure', async () => {
  const fakeTargetClean = new EventEmitter()
  let observedAbort = false
  let commandsRun = 0

  const cleanCode = await runLiveSuite({
    checkBundle: false,
    signalTarget: fakeTargetClean,
    log: () => {},
    errorLog: () => {},
    runCommand: async () => {
      commandsRun += 1
      return true
    },
    startEnvironment: options => new Promise<LiveEnvironment>((_resolve, reject) => {
      options?.signal?.addEventListener('abort', () => {
        observedAbort = true
        const err = new Error('Interrupted by SIGTERM')
        err.name = 'AbortError'
        reject(err)
      }, { once: true })
      setTimeout(() => fakeTargetClean.emit('SIGTERM'), 25)
    }),
  })

  assert.equal(observedAbort, true)
  assert.equal(commandsRun, 0)
  assert.equal(cleanCode, 143)
  assert.equal(fakeTargetClean.listenerCount('SIGTERM'), 0)

  const { root, stateDir } = makeScratch()
  const errors: string[] = []
  const fakeTargetFailed = new EventEmitter()
  try {
    const failedCode = await runLiveSuite({
      checkBundle: false,
      signalTarget: fakeTargetFailed,
      log: () => {},
      errorLog: message => errors.push(message),
      startEnvironment: options => new Promise<LiveEnvironment>((_resolve, reject) => {
        options?.signal?.addEventListener('abort', () => {
          const abortErr = new Error('Interrupted by SIGTERM')
          abortErr.name = 'AbortError'
          const teardownErr = new LiveTeardownError(
            [{ resource: 'rstack-state', message: 'leftover managed state' }],
            root,
            stateDir,
          )
          reject(new AggregateError([abortErr, teardownErr], 'Startup aborted and teardown failed'))
        }, { once: true })
        setTimeout(() => fakeTargetFailed.emit('SIGTERM'), 25)
      }),
    })

    assert.equal(failedCode, 1)
    assert.ok(errors.some(line => line.includes('Live fixture teardown failed') && line.includes(root)))
    assert.equal(fakeTargetFailed.listenerCount('SIGTERM'), 0)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

function writeNodeScript(path: string, body: string, lifetimeMs = 120_000): string {
  writeFileSync(path, `#!${process.execPath}\nsetTimeout(() => process.exit(2), ${lifetimeMs}).unref();\n${body}\n`, { mode: 0o700 })
  chmodSync(path, 0o700)
  return path
}

async function waitForWitness(check: () => boolean, label: string, timeoutMs = 60_000): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (check()) return
    await new Promise(resolveWait => setTimeout(resolveWait, 15))
  }
  throw new Error(`Timed out waiting for ${label}`)
}

function waitForFile(path: string): Promise<void> {
  return waitForWitness(() => existsSync(path), `witness marker ${path}`)
}

async function withWitnessDeadline<T>(promise: Promise<T>, label: string, timeoutMs = 60_000): Promise<T> {
  let timer: NodeJS.Timeout | undefined
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(`Timed out waiting for ${label}`)), timeoutMs)
      }),
    ])
  } finally {
    clearTimeout(timer)
  }
}

async function forceKillWitness(child?: ChildProcess, realKill?: ChildProcess['kill']): Promise<void> {
  if (!child?.pid || child.exitCode !== null || child.signalCode !== null) return
  if (realKill) child.kill = realKill
  const reaped = once(child, 'exit')
  assert.ok(child.kill('SIGKILL'), `Could not kill witness ${child.pid}`)
  await withWitnessDeadline(reaped, `witness ${child.pid} to exit`)
}

function witnessIsAlive(pid: number): boolean {
  assert.ok(Number.isSafeInteger(pid) && pid > 1, `Invalid witness PID ${pid}`)
  try {
    return process.kill(pid, 0)
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ESRCH') return false
    throw error
  }
}

async function reapWitnessPid(pid: number): Promise<void> {
  if (!witnessIsAlive(pid)) return
  try {
    process.kill(pid, 'SIGKILL')
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ESRCH') throw error
    return
  }
  await waitForWitness(() => !witnessIsAlive(pid), `witness ${pid} to be reaped`)
}

test('the CLI exits 1 and preserves recovery state while an owned rstack child survives teardown', async () => {
  const { root } = makeScratch()
  const cliDir = join(root, 'client', 'tests', 'live')
  mkdirSync(cliDir, { recursive: true })
  mkdirSync(join(root, 'client', 'dist'))
  writeFileSync(join(root, 'client', 'dist', 'browser.js'), '')
  // Run the unchanged CLI entry with a bundle marker, without requiring a build.
  const cli = join(cliDir, 'run.ts')
  copyFileSync(fileURLToPath(new URL('./live/run.ts', import.meta.url)), cli)
  for (const name of ['harness.ts', 'manifest.ts']) {
    symlinkSync(fileURLToPath(new URL(`./live/${name}`, import.meta.url)), join(cliDir, name))
  }

  const target = join(root, 'target')
  mkdirSync(join(target, 'debug'), { recursive: true })
  for (const name of [
    'breg', 'bregctl', 'casework', 'caseworkctl', 'coordinator', 'coordinatorctl', 'documents', 'documentsctl',
    'evidence', 'evidencectl', 'messaging', 'messagingctl', 'scheduling', 'schedulingctl', 'registry-render',
    'discovery', 'discoveryctl', 'adapter', 'adapterctl', 'evidence-oid4vp', 'evidence-oid4vci', 'registry-mcp',
    'registry-session',
  ]) {
    symlinkSync(process.execPath, join(target, 'debug', name))
  }

  const fixturePidFile = join(root, 'fixture-pid')
  writeNodeScript(join(root, 'python3'), `
    const { createServer } = require('node:http')
    const { renameSync, writeFileSync } = require('node:fs')
    const marker = ${JSON.stringify(fixturePidFile)}
    writeFileSync(marker + '.tmp', String(process.pid))
    renameSync(marker + '.tmp', marker)
    createServer((_, response) => response.end('ok')).listen(Number(process.argv.at(-1)), '127.0.0.1')
  `, 30_000)

  const readyMarker = join(root, 'cli-witness-ready')
  const stoppedMarker = join(root, 'cli-run-stopped')
  const rstack = writeNodeScript(join(root, 'rstack.mjs'), `
    import assert from 'node:assert/strict'
    import { mkdirSync, readFileSync, renameSync, rmdirSync, writeFileSync } from 'node:fs'
    import { dirname, join } from 'node:path'
    const stateDir = process.env.RSTACK_DEV_STATE_DIR
    const [action, run] = process.argv.slice(5)
    for (const name of ['RSTACK_DEV_DATABASE_URL', 'SESSION_TEST_DATABASE_URL', 'DOCKER_HOST', 'LIVE_TEST_AMBIENT_CREDENTIAL']) {
      assert.ok(!(name in process.env), name + ' reached the fixture subprocess')
    }
    assert.equal(process.env.DOCKER_CONFIG, join(dirname(stateDir), '.docker'))
    if (action === 'start') {
      const plan = JSON.parse(readFileSync(join(run, 'dev.yaml'), 'utf8'))
      assert.equal(plan.journeyFile, 'dev-journeys.yaml')
      assert.ok(!('scenarioFile' in plan))
      const journeys = JSON.parse(readFileSync(join(run, plan.journeyFile), 'utf8'))
      assert.deepEqual(journeys, {
        apiVersion: 'id.registrystack.org/formats/rstack/journeys/v1alpha1',
        kind: 'RStackJourneys',
        journeys: [{
          id: 'discovery-ready',
          steps: [{ id: 'list-services', product: 'discovery', method: 'GET', path: '/v1/services', expect: { status: 200 } }],
        }],
      })
      mkdirSync(join(stateDir, ${JSON.stringify(runIdA)}))
      const marker = ${JSON.stringify(readyMarker)}
      writeFileSync(marker + '.tmp', JSON.stringify({ pid: process.pid, stateDir }))
      renameSync(marker + '.tmp', marker)
      setInterval(() => {}, 1000)
    } else if (action === 'stop') {
      rmdirSync(join(stateDir, run))
      writeFileSync(${JSON.stringify(stoppedMarker)}, run)
    } else {
      throw new Error('Unexpected rstack command')
    }
  `, 30_000)

  const preload = join(root, 'suppress-start-signals.mjs')
  writeFileSync(preload, `
    import { ChildProcess } from 'node:child_process'
    const kill = ChildProcess.prototype.kill
    ChildProcess.prototype.kill = function (signal) {
      if (this.spawnfile === ${JSON.stringify(rstack)} && this.spawnargs[4] === 'start') return true
      return kill.call(this, signal)
    }
  `)

  const parent = spawn(process.execPath, ['--import', preload, cli], {
    env: {
      TMPDIR: root, PATH: root, CARGO_TARGET_DIR: target, RSTACK_BIN: rstack,
      RSTACK_DEV_DATABASE_URL: 'unused-test-database',
      SESSION_TEST_DATABASE_URL: 'unused-session-test-database',
      DOCKER_HOST: 'unused-test-docker-host',
      LIVE_TEST_AMBIENT_CREDENTIAL: 'synthetic-test-sentinel',
    },
    stdio: ['ignore', 'ignore', 'pipe'],
  })
  let stderr = ''
  parent.stderr!.setEncoding('utf8').on('data', chunk => { stderr += chunk })
  const closed = once(parent, 'close')

  try {
    await Promise.race([
      waitForFile(readyMarker),
      closed.then(() => { throw new Error(`CLI exited before starting the witness:\n${stderr}`) }),
    ])
    const { pid, stateDir } = JSON.parse(readFileSync(readyMarker, 'utf8')) as { pid: number; stateDir: string }
    assert.equal(existsSync(fixturePidFile), false, 'The Evidence starter manages its own source mock')
    assert.ok(parent.kill('SIGINT'))
    // The real TERM and KILL grace periods total ten seconds. The witness has
    // its own longer lifetime and the test has a separate CLI deadline.
    const [code, signal] = await withWitnessDeadline(closed, 'live CLI to exit', 16_000)
    assert.equal(signal, null, stderr)
    assert.equal(code, 1, stderr)
    assert.ok(witnessIsAlive(pid), 'Surviving child must still be alive when the CLI exits')
    assert.equal(readFileSync(stoppedMarker, 'utf8'), runIdA)
    assert.equal(existsSync(stateDir), true)
    assert.ok(stderr.includes(`RSTACK_DEV_STATE_DIR=${stateDir}`), stderr)
    assert.ok(stderr.includes('child:rstack dev start') && stderr.includes(`(pid ${pid}) did not exit after SIGTERM and SIGKILL`), stderr)
  } finally {
    try {
      await forceKillWitness(parent)
      if (existsSync(readyMarker)) {
        const { pid } = JSON.parse(readFileSync(readyMarker, 'utf8')) as { pid: number }
        await reapWitnessPid(pid)
      }
      if (existsSync(fixturePidFile)) await reapWitnessPid(Number(readFileSync(fixturePidFile, 'utf8')))
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  }
})

test('a stalled managed stop times out and teardown attempts the remaining run and retains recovery state', async () => {
  const { root, stateDir } = makeScratch()
  const stopLog = join(root, 'stop-log')
  const stalledPidFile = join(root, 'stalled-stop-pid')
  const fakeRstack = writeNodeScript(join(root, 'managed-stop.mjs'), `
    import { appendFileSync, rmdirSync, writeFileSync } from 'node:fs'
    import { join } from 'node:path'
    const [run, clean] = process.argv.slice(6)
    appendFileSync(${JSON.stringify(stopLog)}, run + ':' + (clean ?? '') + '\\n')
    if (run === ${JSON.stringify(runIdA)}) {
      writeFileSync(${JSON.stringify(stalledPidFile)}, String(process.pid))
      setInterval(() => {}, 1000)
    } else {
      rmdirSync(join(${JSON.stringify(stateDir)}, run))
    }
  `)

  try {
    mkdirSync(join(stateDir, runIdA))
    mkdirSync(join(stateDir, runIdB))
    const tracker = createLiveTeardownTracker({
      root,
      stateDir,
      stopRun: (runId, { clean }) => stopRstackRun(fakeRstack, process.env, runId, { clean, timeoutMs: runId === runIdA ? 5_000 : 60_000 }),
    })
    tracker.recordRun(runIdB, { clean: false })
    tracker.recordRun(runIdA, { clean: true })

    await assert.rejects(withWitnessDeadline(tracker.stop(), 'managed rstack teardown'), (error: unknown) => {
      assert.ok(error instanceof LiveTeardownError)
      assert.equal(error.preservedRoot, root)
      assert.deepEqual(error.failures.map(failure => failure.resource), [`rstack-run:${runIdA} (--clean)`, 'rstack-state'])
      assert.match(error.failures[0]!.message, new RegExp(`rstack dev stop ${runIdA} --clean timed out after 5000ms`))
      return true
    })
    assert.equal(readFileSync(stopLog, 'utf8'), `${runIdA}:--clean\n${runIdB}:\n`)
    assert.equal(existsSync(join(stateDir, runIdB)), false)
    assert.equal(existsSync(join(stateDir, runIdA)), true)
    assert.equal(witnessIsAlive(Number(readFileSync(stalledPidFile, 'utf8'))), false)
  } finally {
    try {
      if (existsSync(stalledPidFile)) await reapWitnessPid(Number(readFileSync(stalledPidFile, 'utf8')))
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  }
})

test('runRstackCommand abort settles when child stop deadline expires with no exit and propagates failure through teardown', async () => {
  const { root, stateDir } = makeScratch()
  const readyMarker = join(root, 'rstack-ready')
  const fakeRstack = writeNodeScript(
    join(root, 'fake-rstack.mjs'),
    [
      'import { writeFileSync } from "node:fs";',
      'process.on("SIGTERM", () => {});',
      `writeFileSync(${JSON.stringify(readyMarker)}, "ready");`,
      'setInterval(() => {}, 1000);',
    ].join('\n'),
  )
  let survivingChild: ChildProcess | undefined
  let realKill: ChildProcess['kill'] | undefined
  const otherChild = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 15_000)'], { stdio: 'ignore' })
  const listener = await startLoopbackServer()
  const stoppedRuns: string[] = []

  try {
    mkdirSync(join(stateDir, runIdA), { recursive: true })
    const tracker = createLiveTeardownTracker({
      root,
      stateDir,
      stopRun: async (runId, { clean }) => {
        stoppedRuns.push(`${runId}:${clean}`)
        rmSync(join(stateDir, runId), { recursive: true, force: true })
      },
    })
    tracker.addChild('other-fixture', otherChild)
    tracker.addCloser('other-listener', () => listener.close())
    tracker.recordRun(runIdA, { clean: false })

    const controller = new AbortController()
    const commandPromise = runRstackCommand(
      fakeRstack,
      ['dev', 'start'],
      process.env,
      tracker,
      controller.signal,
      {
        stopChild: (child, label) => {
          survivingChild = child
          realKill = child.kill.bind(child)
          // Suppress OS signal delivery so no child exit arrives before TERM/KILL deadlines expire.
          child.kill = () => true
          return stopChildProcess(child, label, { termTimeoutMs: 30, killTimeoutMs: 30 })
        },
      },
    ).then(() => undefined, (error: unknown) => error)

    await waitForFile(readyMarker)
    controller.abort(new Error('Interrupted by SIGTERM'))

    const commandError = await withWitnessDeadline(commandPromise, 'aborted rstack command')

    assert.ok(commandError instanceof ChildStopError, `Expected ChildStopError, got ${String(commandError)}`)
    assert.ok(survivingChild?.pid, 'Expected real child process witness with OS pid')
    assert.equal(survivingChild.exitCode, null, 'Test witness must still have no exitCode')
    assert.equal(survivingChild.signalCode, null, 'Test witness must still have no signalCode')
    assert.match(commandError.message, /did not exit after SIGTERM and SIGKILL/)

    // Teardown still stops every other owned resource, preserves recovery state, and reports the surviving child.
    let teardownError: unknown
    try {
      await withWitnessDeadline(tracker.stop(), 'tracker cleanup after failed rstack stop')
    } catch (error) {
      teardownError = error
    }

    assert.ok(teardownError instanceof LiveTeardownError, `Expected LiveTeardownError, got ${String(teardownError)}`)
    assert.ok(otherChild.exitCode !== null || otherChild.signalCode !== null, 'Other owned child must be stopped')
    assert.equal(listener.isListening(), false, 'Other owned listener must be closed')
    assert.deepEqual(stoppedRuns, [`${runIdA}:false`], 'Recorded rstack run must be stopped')
    assert.ok(
      teardownError.failures.some(f => f.resource === 'child:rstack dev start' && f.message.includes(String(survivingChild!.pid))),
      'Teardown error must name the surviving child and its pid',
    )
    assert.ok(teardownError.message.includes(root), 'Teardown error must report preserved recovery root')
    assert.ok(teardownError.message.includes(`RSTACK_DEV_STATE_DIR=${stateDir}`), 'Teardown error must report RSTACK_DEV_STATE_DIR')
    assert.equal(existsSync(root), true, 'Scratch root must be preserved when a child fails to stop')
  } finally {
    try {
      await Promise.all([forceKillWitness(survivingChild, realKill), forceKillWitness(otherChild), listener.close()])
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  }
})

test('runLiveSuite settles when suite child fails to stop with no exit, runs fixture teardown, reports recovery path, and exits 1', async () => {
  // Part A: tracker-backed LiveEnvironment preserves recovery state and stops other fixtures.
  {
    const { root, stateDir } = makeScratch()
    const readyMarker = join(root, 'suite-ready-a')
    const errors: string[] = []
    const fakeTarget = new EventEmitter()
    let survivingChild: ChildProcess | undefined
    let realKill: ChildProcess['kill'] | undefined
    const fixtureChild = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 15_000)'], { stdio: 'ignore' })
    const listener = await startLoopbackServer()

    try {
      const tracker = createLiveTeardownTracker({
        root,
        stateDir,
        stopRun: async () => {},
      })
      tracker.addChild('fixture-child', fixtureChild)
      tracker.addCloser('fixture-listener', () => listener.close())

      const exitCode = await withWitnessDeadline(runLiveSuite({
        checkBundle: false,
        signalTarget: fakeTarget,
        log: () => {},
        errorLog: message => errors.push(message),
        resolveDeno: async () => undefined,
        startEnvironment: async () => ({
          manifest: {} as LiveManifest,
          manifestPath: join(root, 'live-manifest.json'),
          root,
          stateDir,
          recordTeardownFailure: failure => tracker.recordFailure(failure),
          stop: () => tracker.stop(),
        }),
        runCommand: (label, _command, _args, env, signal) => {
          const promise = spawnSuiteCommand(
            label,
            process.execPath,
            [
              '-e',
              surviveTerminationScript,
              readyMarker,
            ],
            env,
            signal,
            () => {},
            message => errors.push(message),
            (child, childLabel) => {
              survivingChild = child
              realKill = child.kill.bind(child)
              child.kill = () => true
              return stopChildProcess(child, childLabel, { termTimeoutMs: 30, killTimeoutMs: 30 })
            },
          )
          return Promise.all([promise, waitForFile(readyMarker).then(() => fakeTarget.emit('SIGINT'))])
            .then(([passed]) => passed)
        },
      }), 'suite with tracker-backed recovery')

      assert.equal(exitCode, 1, 'Surviving suite child must force exit 1, not signal exit 130')
      assert.ok(survivingChild?.pid && survivingChild.exitCode === null && survivingChild.signalCode === null)
      assert.ok(fixtureChild.exitCode !== null || fixtureChild.signalCode !== null, 'Fixture child must still be stopped')
      assert.equal(listener.isListening(), false, 'Fixture listener must still be closed')
      assert.equal(existsSync(root), true, 'Scratch root must remain preserved for recovery')
      assert.ok(
        errors.some(line => line.includes('Live fixture teardown failed') && line.includes(root) && line.includes(`RSTACK_DEV_STATE_DIR=${stateDir}`)),
        'Must surface LiveTeardownError with recovery path',
      )
      assert.ok(
        errors.some(line => line.includes('child:Node 24 (13 products)') && line.includes(String(survivingChild!.pid))),
        'Must identify the surviving suite child and its pid',
      )
      assert.equal(fakeTarget.listenerCount('SIGINT'), 0)
      assert.equal(fakeTarget.listenerCount('SIGTERM'), 0)
    } finally {
      try {
        await Promise.all([forceKillWitness(survivingChild, realKill), forceKillWitness(fixtureChild), listener.close()])
      } finally {
        rmSync(root, { recursive: true, force: true })
      }
    }
  }

  // Part B: even when env.stop() resolves cleanly without recordTeardownFailure, exit 1 and recovery path take precedence over signal code.
  {
    const { root, stateDir } = makeScratch()
    const readyMarker = join(root, 'suite-ready-b')
    const errors: string[] = []
    const fakeTarget = new EventEmitter()
    let stopCount = 0
    let survivingChild: ChildProcess | undefined
    let realKill: ChildProcess['kill'] | undefined

    try {
      const exitCode = await withWitnessDeadline(runLiveSuite({
        checkBundle: false,
        signalTarget: fakeTarget,
        log: () => {},
        errorLog: message => errors.push(message),
        resolveDeno: async () => undefined,
        startEnvironment: async () => ({
          manifest: {} as LiveManifest,
          manifestPath: join(root, 'live-manifest.json'),
          root,
          stateDir,
          stop: async () => {
            stopCount += 1
          },
        }),
        runCommand: (label, _command, _args, env, signal) => {
          const promise = spawnSuiteCommand(
            label,
            process.execPath,
            [
              '-e',
              surviveTerminationScript,
              readyMarker,
            ],
            env,
            signal,
            () => {},
            message => errors.push(message),
            (child, childLabel) => {
              survivingChild = child
              realKill = child.kill.bind(child)
              child.kill = () => true
              return stopChildProcess(child, childLabel, { termTimeoutMs: 30, killTimeoutMs: 30 })
            },
          )
          return Promise.all([promise, waitForFile(readyMarker).then(() => fakeTarget.emit('SIGINT'))])
            .then(([passed]) => passed)
        },
      }), 'suite with fallback recovery')

      assert.equal(stopCount, 1, 'env.stop() must still run once')
      assert.equal(exitCode, 1, 'Child stop failure must take precedence over SIGINT exit code 130')
      assert.ok(
        errors.some(line => line.includes('Live fixture teardown failed') && line.includes(root) && line.includes(`RSTACK_DEV_STATE_DIR=${stateDir}`)),
        'Must surface recovery path even when stub env.stop() succeeded',
      )
      assert.equal(fakeTarget.listenerCount('SIGINT'), 0)
      assert.equal(fakeTarget.listenerCount('SIGTERM'), 0)
    } finally {
      await forceKillWitness(survivingChild, realKill)
      rmSync(root, { recursive: true, force: true })
    }
  }
})

test('resolveDenoCommand is bounded and cancellable, and interruption between Node and Deno suites stops the probe and fixtures', async () => {
  const { root, stateDir } = makeScratch()
  let timedOutProbeChild: ChildProcess | undefined
  let abortedProbeChild: ChildProcess | undefined
  try {
    // Part A: bounded timeout stops a stalled probe child and resolves undefined.
    const timeoutMarker = join(root, 'deno-timeout-ready')
    const stalledTimeoutProbe = writeNodeScript(
      join(root, 'stalled-deno-timeout.mjs'),
      [
        'import { writeFileSync } from "node:fs";',
        `writeFileSync(${JSON.stringify(timeoutMarker)}, "ready");`,
        'setInterval(() => {}, 1000);',
      ].join('\n'),
    )
    const timeoutErrors: string[] = []
    const timedOutResult = await withWitnessDeadline(resolveDenoCommand(undefined, {
      command: stalledTimeoutProbe,
      timeoutMs: 80,
      errorLog: message => timeoutErrors.push(message),
      stopChild: (child, label) => {
        timedOutProbeChild = child
        return stopChildProcess(child, label, { termTimeoutMs: 10_000, killTimeoutMs: 10_000 })
      },
    }), 'stalled Deno probe timeout')
    assert.equal(timedOutResult, undefined)
    assert.ok(timedOutProbeChild?.pid, 'Expected real Deno probe child process')
    assert.ok(
      timedOutProbeChild.exitCode !== null || timedOutProbeChild.signalCode !== null,
      'Timed-out Deno probe child must be stopped',
    )
    assert.ok(timeoutErrors.some(line => line.includes('timed out after 80ms')))

    // Part B: SIGINT between Node and Deno suites cancels an active stalled probe, runs env.stop() once, and exits 130.
    const abortMarker = join(root, 'deno-abort-ready')
    const stalledAbortProbe = writeNodeScript(
      join(root, 'stalled-deno-abort.mjs'),
      [
        'import { writeFileSync } from "node:fs";',
        `writeFileSync(${JSON.stringify(abortMarker)}, "ready");`,
        'setInterval(() => {}, 1000);',
      ].join('\n'),
    )
    const fakeTarget = new EventEmitter()
    const commandsStarted: string[] = []
    const logs: string[] = []
    const errors: string[] = []
    let stopCount = 0
    const exitCode = await withWitnessDeadline(runLiveSuite({
      checkBundle: false,
      signalTarget: fakeTarget,
      log: message => logs.push(message),
      errorLog: message => errors.push(message),
      startEnvironment: async () => ({
        manifest: {} as LiveManifest,
        manifestPath: join(root, 'live-manifest.json'),
        root,
        stateDir,
        stop: async () => {
          stopCount += 1
        },
      }),
      runCommand: async label => {
        commandsStarted.push(label)
        return true
      },
      resolveDeno: signal => {
        const promise = resolveDenoCommand(signal, {
          command: stalledAbortProbe,
          timeoutMs: 60_000,
          errorLog: message => errors.push(message),
          stopChild: (child, label) => {
            abortedProbeChild = child
            return stopChildProcess(child, label, { termTimeoutMs: 10_000, killTimeoutMs: 10_000 })
          },
        })
        return Promise.all([promise, waitForFile(abortMarker).then(() => fakeTarget.emit('SIGINT'))])
          .then(([deno]) => deno)
      },
    }), 'suite with an interrupted Deno probe')

    assert.equal(exitCode, 130)
    assert.equal(stopCount, 1, 'env.stop() must run once when interrupted during Deno probe')
    assert.deepEqual(commandsStarted, ['Node 24 (13 products)'], 'Deno and Chromium suites must not run after probe interruption')
    assert.ok(abortedProbeChild?.pid, 'Expected real Deno probe child during interruption')
    assert.ok(
      abortedProbeChild.exitCode !== null || abortedProbeChild.signalCode !== null,
      'Aborted Deno probe child must have exited',
    )
    assert.equal(logs.some(line => line.includes('Skipped: deno')), false, 'Interrupted probe must not log a misleading skip')
    assert.equal(fakeTarget.listenerCount('SIGINT'), 0)
    assert.equal(fakeTarget.listenerCount('SIGTERM'), 0)

    // Part C: failed probe stop on interruption propagates through teardown with recovery path and exits 1.
    const stuckMarker = join(root, 'deno-stuck-ready')
    const stuckProbe = writeNodeScript(
      join(root, 'stalled-deno-stuck.mjs'),
      [
        'import { writeFileSync } from "node:fs";',
        'process.on("SIGTERM", () => {});',
        `writeFileSync(${JSON.stringify(stuckMarker)}, "ready");`,
        'setInterval(() => {}, 1000);',
      ].join('\n'),
    )
    const stuckTarget = new EventEmitter()
    const stuckErrors: string[] = []
    let stuckChild: ChildProcess | undefined
    let stuckRealKill: ChildProcess['kill'] | undefined
    const trackerRoot = mkdtempSync(join(tmpdir(), 'rstack-ts-teardown-probe-'))
    const trackerStateDir = join(trackerRoot, 'rstack-state')
    mkdirSync(trackerStateDir, { recursive: true, mode: 0o700 })
    const tracker = createLiveTeardownTracker({
      root: trackerRoot,
      stateDir: trackerStateDir,
      stopRun: async () => {},
    })
    try {
      const stuckExit = await withWitnessDeadline(runLiveSuite({
        checkBundle: false,
        signalTarget: stuckTarget,
        log: () => {},
        errorLog: message => stuckErrors.push(message),
        startEnvironment: async () => ({
          manifest: {} as LiveManifest,
          manifestPath: join(trackerRoot, 'live-manifest.json'),
          root: trackerRoot,
          stateDir: trackerStateDir,
          recordTeardownFailure: failure => tracker.recordFailure(failure),
          stop: () => tracker.stop(),
        }),
        runCommand: async () => true,
        resolveDeno: signal => {
          const promise = resolveDenoCommand(signal, {
            command: stuckProbe,
            timeoutMs: 60_000,
            errorLog: message => stuckErrors.push(message),
            stopChild: (child, label) => {
              stuckChild = child
              stuckRealKill = child.kill.bind(child)
              child.kill = () => true
              return stopChildProcess(child, label, { termTimeoutMs: 30, killTimeoutMs: 30 })
            },
          })
          return Promise.all([promise, waitForFile(stuckMarker).then(() => stuckTarget.emit('SIGTERM'))])
            .then(([deno]) => deno)
        },
      }), 'suite with a surviving Deno probe')

      assert.equal(stuckExit, 1, 'Failed Deno probe stop must exit 1, not 143')
      assert.equal(existsSync(trackerRoot), true, 'Recovery root must be preserved when probe fails to stop')
      assert.ok(
        stuckErrors.some(line => line.includes('Live fixture teardown failed') && line.includes(trackerRoot)),
        'Must surface LiveTeardownError with recovery path for surviving Deno probe',
      )
    } finally {
      await forceKillWitness(stuckChild, stuckRealKill)
      rmSync(trackerRoot, { recursive: true, force: true })
    }
  } finally {
    try {
      await Promise.all([forceKillWitness(timedOutProbeChild), forceKillWitness(abortedProbeChild)])
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  }
})

test('waitForReady converts direct fixture spawn failure to rejection so startup cleanup stops previously acquired resources', async () => {
  const { root, stateDir } = makeScratch()
  const nonExecutable = join(root, 'not-executable-fixture')
  writeFileSync(nonExecutable, '#!/bin/sh\nexit 0\n', { mode: 0o600 })
  chmodSync(nonExecutable, 0o600)

  const acquiredChild = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 15_000)'], { stdio: 'ignore' })
  const listener = await startLoopbackServer()
  const stoppedRuns: string[] = []

  try {
    mkdirSync(join(stateDir, runIdA), { recursive: true })
    const tracker = createLiveTeardownTracker({
      root,
      stateDir,
      stopRun: async (runId, { clean }) => {
        stoppedRuns.push(`${runId}:${clean}`)
        rmSync(join(stateDir, runId), { recursive: true, force: true })
      },
    })
    tracker.addChild('acquired-child', acquiredChild)
    tracker.addCloser('acquired-listener', () => listener.close())
    tracker.recordRun(runIdA, { clean: false })

    // Existing file without execute permission passes existsSync but emits async 'error' (EACCES) on spawn.
    const badFixture = spawn(nonExecutable, [], { stdio: ['ignore', 'pipe', 'pipe'] })
    tracker.addChild('non-exec-fixture', badFixture)

    let caught: unknown
    try {
      await waitForReady('http://127.0.0.1:1/ready', 'non-exec-fixture', badFixture, 60_000)
    } catch (error) {
      caught = error
      await tracker.stop()
    }

    assert.ok(caught instanceof Error, `Expected startup rejection, got ${String(caught)}`)
    assert.match(caught.message, /non-exec-fixture failed to start:/)
    assert.match(caught.message, /EACCES/)
    assert.ok(acquiredChild.exitCode !== null || acquiredChild.signalCode !== null, 'Previously acquired child must be stopped')
    assert.equal(listener.isListening(), false, 'Previously acquired listener must be closed')
    assert.deepEqual(stoppedRuns, [`${runIdA}:false`], 'Previously started rstack run must be stopped')
    assert.equal(existsSync(root), false, 'Clean startup rollback must remove scratch root without spurious unspawned-child failure')

    // Also confirm early non-zero exit rejects with captured stderr.
    const exitingChild = spawn(process.execPath, ['-e', 'console.error("bad config"); process.exit(2)'], {
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    await assert.rejects(
      () => waitForReady('http://127.0.0.1:1/ready', 'exiting-fixture', exitingChild, 60_000),
      (error: unknown) => {
        assert.ok(error instanceof Error)
        assert.match(error.message, /exiting-fixture exited before becoming ready \(code 2/)
        return true
      },
    )
  } finally {
    try {
      await Promise.all([forceKillWitness(acquiredChild), listener.close()])
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  }
})

test('waitForReady aborts a request stalled before response headers at the readiness deadline', async () => {
  const child = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 15_000)'], { stdio: 'ignore' })
  let receivedRequest = false
  let closedRequest: Promise<void> | undefined
  const server = createServer((_, response) => {
    receivedRequest = true
    closedRequest = once(response, 'close').then(() => {})
  })

  try {
    server.listen(0, '127.0.0.1')
    await withWitnessDeadline(once(server, 'listening'), 'readiness witness listener')
    const { port } = server.address() as AddressInfo
    const url = `http://127.0.0.1:${port}/healthz`
    await assert.rejects(
      withWitnessDeadline(waitForReady(url, 'stalled fixture', child, 500), 'readiness request deadline'),
      /stalled fixture did not become ready/,
    )
    assert.ok(receivedRequest && closedRequest, 'The server must have received the request')
    await withWitnessDeadline(closedRequest, 'stalled readiness request to close')
    assert.ok(child.pid && witnessIsAlive(child.pid), 'The fixture must still be running')
  } finally {
    server.closeAllConnections()
    const closed = new Promise<void>(resolveClose => server.close(() => resolveClose()))
    await Promise.all([withWitnessDeadline(closed, 'readiness listener to close'), forceKillWitness(child)])
  }
})

test('runRstackCommand enforces 8 MiB per-stream byte cap, stops noisy children on overflow, and waits for stdio close', async () => {
  assert.equal(RSTACK_MAX_BUFFER_BYTES, 8 * 1024 * 1024)
  const { root } = makeScratch()
  try {
    // Verify each stream stops a noisy child before its finite output loop ends.
    for (const stream of ['stdout', 'stderr'] as const) {
      const noisy = writeNodeScript(join(root, `noisy-${stream}.mjs`), `
        let remaining = 100;
        const writes = setInterval(() => {
          process.${stream}.write("x".repeat(256));
          if (--remaining === 0) clearInterval(writes);
        }, 5);
      `)
      let noisyChild: ChildProcess | undefined
      try {
        const command = runRstackCommand(noisy, ['dev', 'start'], process.env, undefined, undefined, {
          maxBufferBytes: 1024,
          stopChild: (child, label) => {
            noisyChild = child
            return stopChildProcess(child, label, { termTimeoutMs: 10_000, killTimeoutMs: 10_000 })
          },
        })
        await assert.rejects(
          withWitnessDeadline(command, `noisy ${stream} command`),
          error => error instanceof Error && error.message.endsWith(`exceeded ${stream} buffer limit (1024 bytes)`),
        )
        assert.ok(noisyChild?.pid, `Expected real noisy ${stream} child witness`)
        assert.ok(noisyChild.exitCode !== null || noisyChild.signalCode !== null, 'Noisy child must be stopped on overflow')
      } finally {
        await forceKillWitness(noisyChild)
      }
    }

    // A fast child overflowing stderr before exiting 0 still fails the buffer check.
    const fastStderrOverflow = writeNodeScript(
      join(root, 'fast-stderr.mjs'),
      'process.stderr.write("x".repeat(2048)); process.stdout.write("{\\"ok\\":true}\\n");',
    )
    await assert.rejects(
      withWitnessDeadline(
        runRstackCommand(fastStderrOverflow, ['dev', 'status'], process.env, undefined, undefined, { maxBufferBytes: 1024 }),
        'fast stderr overflow command',
      ),
      /exceeded stderr buffer limit \(1024 bytes\)/,
    )

    // Multi-byte UTF-8 counts exact bytes, not UTF-16 string length (600 * 'é' = 600 chars, 1200 bytes > 1024).
    const utf8Overflow = writeNodeScript(
      join(root, 'utf8-overflow.mjs'),
      'process.stdout.write("é".repeat(600));',
    )
    await assert.rejects(
      withWitnessDeadline(
        runRstackCommand(utf8Overflow, ['dev', 'status'], process.env, undefined, undefined, { maxBufferBytes: 1024 }),
        'UTF-8 overflow command',
      ),
      /exceeded stdout buffer limit \(1024 bytes\)/,
    )

    // Wait for full stdio close and decode multi-byte UTF-8 split across chunks without corruption.
    const chunkedJson = writeNodeScript(
      join(root, 'chunked-json.mjs'),
      [
        'const payload = Buffer.from(JSON.stringify({ ok: true, label: "café-🚀-".repeat(20) }), "utf8");',
        'const split = payload.indexOf(0xc3) + 1;',
        'process.stdout.write(payload.subarray(0, split));',
        'setTimeout(() => { process.stdout.write(payload.subarray(split)); }, 20);',
      ].join('\n'),
    )
    const stdout = await withWitnessDeadline(
      runRstackCommand(chunkedJson, ['dev', 'status'], process.env, undefined, undefined, { maxBufferBytes: 1024 }),
      'chunked UTF-8 command',
    )
    const parsed = JSON.parse(stdout) as { ok: boolean; label: string }
    assert.equal(parsed.ok, true)
    assert.equal(parsed.label, 'café-🚀-'.repeat(20))
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

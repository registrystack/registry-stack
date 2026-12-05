import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createServer } from 'node:http'
import { setTimeout as pause } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { reviewChecks } from './door-probe.mjs'
import { json } from './reference-browser.mjs'

const probeSource = fileURLToPath(new URL('./', import.meta.url))
const probeRoot = '/run/reference/probes'
const door = '127.0.0.1:8601'

export async function proveReviewDoor({ compose, runProbe }, reviewer, proposal) {
  function reachFrom(service, targets) {
    return JSON.parse(runProbe(service, ['-v', `${probeSource}:${probeRoot}:ro`], [
      '--input-type=module', '-e', `
        const { reachAll } = await import('${probeRoot}/door-probe.mjs')
        console.log(JSON.stringify(await reachAll(${JSON.stringify(targets)})))
      `,
    ]))
  }

  const desk = reachFrom('function-relay', [['127.0.0.1', 8601], ['127.0.0.1', 8131], ['upstreams', 8601]])
  assert.deepEqual(desk, { '127.0.0.1:8601': 'refused', '127.0.0.1:8131': 'refused', 'upstreams:8601': 'unreachable' })
  compose('exec', '-T', 'function-relay', '/bin/sh', '-ec', 'test ! -S /run/registry/doors/review.sock')
  const products = reachFrom('upstreams', [['127.0.0.1', 8601], ['127.0.0.1', 8125], ['127.0.0.1', 8130]])
  assert.deepEqual(products, { '127.0.0.1:8601': 'connected', '127.0.0.1:8125': 'refused', '127.0.0.1:8130': 'refused' })

  // The stand-in receives the normal Casework bearer from the tested gateway.
  // It never returns the bearer, writes it to disk or receives it in arguments.
  compose('stop', 'casework')
  let probe
  try {
    probe = runProbe('upstreams', ['-d', '-v', `${probeSource}:${probeRoot}:ro`],
      [`${probeRoot}/review-door-proof.mjs`, proposal]).trim()
    let response
    for (let attempt = 0; attempt < 25; attempt++) {
      response = await reviewer.app('/casework/v1/review-tasks?accessProfile=staff')
      if (response.status === 200) break
      await pause(200)
    }
    assert.equal(response.status, 200, 'The review probe did not answer in Casework’s place.')
    const answers = json(response)
    assert.deepEqual(answers, {
      allowed: '200', 'outside allow-list': '403 session.refused',
      'missing bearer': '403 session.refused', 'unknown bearer': '401 session.expired',
    })
    return { desk, products, answers }
  } finally {
    try {
      if (probe) execFileSync('docker', ['stop', probe], { stdio: 'ignore' })
    } finally {
      compose('start', 'casework')
    }
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const proposal = process.argv[2]
  const server = createServer(async (incoming, outgoing) => {
    try {
      assert.ok(incoming.headers.authorization?.startsWith('Bearer '), 'Casework received no bearer.')
      const found = await reviewChecks({ door, authorization: incoming.headers.authorization, proposal, profile: 'reviewer' })
      outgoing.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(found))
    } catch {
      outgoing.writeHead(500).end()
    }
  })
  server.listen(8500, '127.0.0.1')
  process.once('SIGTERM', () => server.close())
}

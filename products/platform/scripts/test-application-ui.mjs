// SPDX-License-Identifier: Apache-2.0
// Application and browser fixtures for test-rstack-dev.py. Use synthetic data only.
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { pathToFileURL } from 'node:url'

function redirect(res, target) {
  res.writeHead(303, { Location: target }).end()
}

async function runHost() {
  const config = JSON.parse(await readFile(process.env.FIXTURE_CONFIG, 'utf8'))
  const { origin, client, oidc, breg } = config
  const callback = origin + '/callback'
  const pending = new Map()
  const sessions = new Map()
  const random = () => randomBytes(32).toString('base64url')
  createServer(async (req, res) => {
    try {
      if (req.headers.host !== new URL(origin).host) return res.writeHead(403).end()
      const url = new URL(req.url, origin)
      if (url.pathname === '/health' || url.pathname === '/staffing') return res.end('Built application')
      if (url.pathname === '/session/sign-in') {
        const state = random()
        const verifier = random()
        pending.set(state, verifier)
        const parameters = new URLSearchParams({ client_id: client, redirect_uri: callback, response_type: 'code',
          state, nonce: random(), scope: 'openid', resource: breg.audience, code_challenge_method: 'S256',
          code_challenge: createHash('sha256').update(verifier).digest('base64url') })
        return redirect(res, oidc.issuer + '/authorize?' + parameters)
      }
      if (url.pathname === '/callback') {
        const state = url.searchParams.get('state')
        const verifier = pending.get(state)
        if (!verifier) return res.writeHead(403).end()
        pending.delete(state)
        const response = await fetch(oidc.issuer + '/token', {
          method: 'POST', body: new URLSearchParams({ grant_type: 'authorization_code', client_id: client,
            client_secret: await readFile(oidc.clientSecretFile, 'utf8'), code: url.searchParams.get('code'),
            redirect_uri: callback, code_verifier: verifier, resource: breg.audience }),
        })
        assert.equal(response.status, 200)
        const session = random()
        sessions.set(session, (await response.json()).access_token)
        res.setHeader('Set-Cookie', 'fixture-session=' + session + '; Path=/; HttpOnly; SameSite=Lax')
        return redirect(res, origin + '/staff/')
      }
      if (url.pathname === '/api/records') {
        const session = req.headers.cookie?.match(/(?:^|; )fixture-session=([^;]+)/u)?.[1]
        if (!sessions.has(session)) return res.writeHead(401).end()
        const write = req.method === 'POST'
        if (write && (req.headers.origin !== origin || req.headers['registry-client'] !== 'page')) {
          return res.writeHead(403).end()
        }
        const endpoint = write ? '/v1/actions/review-action' : '/v1/records/records'
        const headers = { Authorization: 'Bearer ' + sessions.get(session) }
        let body
        if (write) {
          headers['Content-Type'] = 'application/json'
          headers['Idempotency-Key'] = random()
          body = JSON.stringify({ input: { name: 'Browser-created Record', owner: 'alice' } })
        }
        const response = await fetch(breg.baseUrl + endpoint + '?accessProfile=operator', { method: req.method, headers, body })
        res.writeHead(response.status, { 'content-type': 'application/json' }).end(await response.text())
        return
      }
      res.writeHead(404).end()
    } catch {
      res.writeHead(500).end('Application fixture failed')
    }
  }).listen(config.port, '127.0.0.1')
}

async function exercise(browserFile, origin) {
  const { chromium } = await import(pathToFileURL(browserFile).href)
  const browser = await chromium.launch({ executablePath: process.env.PLAYWRIGHT_CHROMIUM })
  try {
    const page = await browser.newPage()
    assert.equal((await page.goto(origin + '/staff/')).status(), 200)
    assert.equal(await page.locator('h1').textContent(), 'External frontend')
    assert.equal((await page.request.get(origin + '/api/records')).status(), 401)
    await page.goto(origin + '/session/sign-in')
    await page.locator('input[name=identity][value=alice]').check()
    await page.getByRole('button', { name: 'Sign in' }).click()
    await page.waitForURL(origin + '/staff/')
    assert.equal(await page.locator('h1').textContent(), 'External frontend')
    assert.equal((await page.context().cookies(origin)).some(cookie => cookie.name === 'fixture-session' && cookie.httpOnly), true)
    assert.deepEqual(await page.evaluate(async () => {
      const read = () => fetch('/api/records').then(response => response.json())
      const before = (await read()).items.map(item => item.domainData.name)
      const refused = await fetch('/api/records', { method: 'POST' })
      const created = await fetch('/api/records', { method: 'POST', headers: { 'Registry-Client': 'page' } })
      const after = (await read()).items.map(item => item.domainData.name).sort()
      return { before, refused: refused.status, created: created.status, after }
    }), { before: ["Alice's record"], refused: 403, created: 200, after: ["Alice's record", 'Browser-created Record'] })
    assert.equal((await page.request.post(origin + '/api/records', {
      headers: { Origin: 'https://foreign.example', 'Registry-Client': 'page' },
    })).status(), 403)
    assert.equal(await (await page.request.get(origin + '/staffing')).text(), 'Built application')
    assert.deepEqual(await page.evaluate(async () => {
      const connect = path => new Promise(resolve => {
        const socket = new WebSocket(location.origin.replace('http:', 'ws:') + path)
        socket.onmessage = event => resolve(event.data)
        socket.onerror = () => resolve('refused')
      })
      return [await connect('/staff/hmr'), await connect('/staffing/hmr')]
    }), ['ok', 'refused'])
    assert.equal((await page.context().cookies(origin)).some(cookie => cookie.name === 'frontend'), false)
  } finally {
    await browser.close()
  }
}

if (process.env.FIXTURE_CONFIG) await runHost()
else await exercise(...process.argv.slice(2))

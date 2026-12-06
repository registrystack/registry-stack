// A browser stand-in for the reference host journeys. It speaks HTTPS to the
// published app and issuer ports, keeps cookies, and signs a person in
// through Session with the issuer's own sign-in flow, as a browser would.
// Redirects are returned, never followed.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { request as httpsRequest } from 'node:https'
import { join } from 'node:path'

export const origin = 'https://127.0.0.1:8443'
export const issuer = 'https://identity.reference.test:9443'
export const json = response => JSON.parse(response.body.toString('utf8'))

// The host's exchange, Browser, Compose and namespace probe helpers for one
// running reference host.
export function referenceHost({ config, appPort, issuerPort, composeArgs }) {
  assert.equal(composeArgs[0], 'compose', 'Pass the Compose command after the ports.')
  const ca = readFileSync(join(config, 'trust/https-ca.pem'))

  // One HTTPS exchange with the logical origin or issuer, connected to its
  // published loopback port.
  function exchange(url, { method = 'GET', headers = {}, body } = {}) {
    const target = new URL(url)
    const port = target.origin === origin ? appPort : target.origin === issuer ? issuerPort : undefined
    assert.ok(port, 'Only the reference origin and issuer are reachable.')
    return new Promise((resolve, reject) => {
      const outgoing = httpsRequest({
        host: '127.0.0.1', port, servername: target.hostname === '127.0.0.1' ? undefined : target.hostname,
        method, path: target.pathname + target.search, ca, minVersion: 'TLSv1.2',
        headers: { Host: target.host, ...headers }, timeout: 15_000,
        checkServerIdentity: (_host, certificate) => {
          const names = certificate.subjectaltname ?? ''
          const expected = target.hostname === '127.0.0.1' ? 'IP Address:127.0.0.1' : 'DNS:' + target.hostname
          return names.split(', ').includes(expected) ? undefined : new Error('Unexpected server certificate.')
        },
      }, response => {
        const chunks = []
        response.on('data', chunk => chunks.push(chunk))
        response.on('end', () => resolve({ status: response.statusCode, headers: response.headers, body: Buffer.concat(chunks) }))
      })
      outgoing.on('timeout', () => outgoing.destroy(new Error('timeout')))
      outgoing.on('error', reject)
      outgoing.end(body)
    })
  }

  class Browser {
    cookies = new Map()
    // Every answer this browser received, for a scan of what reached it.
    received = []

    remember(response) {
      this.received.push(response)
      for (const line of response.headers['set-cookie'] ?? []) {
        const [pair] = line.split(';')
        const at = pair.indexOf('=')
        const name = pair.slice(0, at).trim()
        const value = pair.slice(at + 1).trim()
        if (value) this.cookies.set(name, value)
        else this.cookies.delete(name)
      }
    }

    cookieHeader() {
      return [...this.cookies].map(([name, value]) => name + '=' + value).join('; ')
    }

    // A page's call. A body that is not a string is sent as JSON.
    async app(path, { method = 'GET', body, headers = {} } = {}) {
      const write = method !== 'GET' && method !== 'HEAD'
      const response = await exchange(origin + path, {
        method,
        headers: {
          ...(this.cookies.size ? { Cookie: this.cookieHeader() } : {}),
          'Registry-Client': 'page', Accept: 'application/json',
          ...(write ? { Origin: origin } : {}),
          ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
          ...headers,
        },
        body: body === undefined || typeof body === 'string' ? body : JSON.stringify(body),
      })
      this.remember(response)
      return response
    }

    // Session sends the browser to the issuer once per audience of the sign-in.
    // Each hop answers the issuer's sign-in flow with the person's password.
    async signIn(page, username, secret) {
      let response = await exchange(origin + '/session/sign-in?return=' + encodeURIComponent(page))
      this.remember(response)
      for (let hop = 0; hop < 4; hop++) {
        assert.ok([302, 303].includes(response.status), 'Session sign-in should redirect, got HTTP ' + response.status)
        const back = await issuerSignIn(new URL(response.headers.location, origin), username, secret)
        assert.equal(back.origin + back.pathname, origin + '/session/callback')
        response = await this.app(back.pathname + back.search, { headers: { Accept: 'text/html' } })
        if (response.status === 200) {
          assert.ok(this.cookies.has('__Host-registry-session'), 'Session set no session cookie.')
          return
        }
      }
      assert.fail('Session did not finish the sign-in.')
    }
  }

  // Answer the issuer's sign-in flow for one authorization request and
  // return the redirect URI the issuer sends the browser back to.
  async function issuerSignIn(authorize, username, secret) {
    assert.equal(authorize.origin + authorize.pathname, issuer + '/oauth2/authorize')
    const gate = await exchange(authorize.href)
    assert.equal(gate.status, 302, 'The issuer should send the person to its sign-in page.')
    const gateUrl = new URL(gate.headers.location, issuer)
    const authId = gateUrl.searchParams.get('authId')
    const executionId = gateUrl.searchParams.get('executionId')
    assert.ok(authId && executionId, 'The issuer sign-in page needs its flow identifiers.')
    const flow = async payload => exchange(issuer + '/flow/execute', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
    })
    const first = json(await flow({ executionId }))
    const action = first.data?.actions?.find(item => item.nextNode === 'credentials_auth')?.ref
    assert.ok(action, 'The issuer offered no password sign-in.')
    const submit = { executionId: first.executionId, action, inputs: { username, password: secret } }
    if (first.challengeToken) submit.challengeToken = first.challengeToken
    const done = json(await flow(submit))
    assert.equal(done.flowStatus, 'COMPLETE', 'The issuer refused the synthetic person.')
    const callback = await exchange(issuer + '/oauth2/auth/callback', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ authId, assertion: done.assertion }),
    })
    assert.equal(callback.status, 200, 'The issuer refused the sign-in assertion.')
    return new URL(json(callback).redirect_uri)
  }

  function compose(...args) {
    const result = spawnSync('docker', [...composeArgs, ...args], { encoding: 'utf8', maxBuffer: 16 << 20 })
    if (result.status !== 0) {
      throw new Error('Compose command failed: ' + args.slice(0, 4).join(' ') + '\n' + result.stderr.slice(-2000))
    }
    return result.stdout
  }

  // The desk's image and user, in one existing namespace, with no capabilities.
  function runProbe(service, options, args, input = '') {
    const position = compose('ps', '-q', service).trim()
    assert.match(position, /^[0-9a-f]{12,64}$/, 'The probe namespace is not running.')
    const desk = JSON.parse(compose('config', '--format', 'json')).services.desk
    const result = spawnSync('docker', ['run', '--rm', '--pull', 'never', '--network', `container:${position}`,
      '--user', desk.user, '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
      ...options, desk.image, 'node', ...args], { encoding: 'utf8', maxBuffer: 1 << 20, input })
    if (result.status !== 0) throw new Error('The namespace probe failed.\n' + result.stderr.slice(-2000))
    return result.stdout
  }

  // Send any input without putting it into the container arguments.
  function inProducts(script, input) {
    return runProbe('upstreams', ['-i'], ['--input-type=module', '-e', script], input)
  }

  return { exchange, Browser, issuerSignIn, compose, inProducts, runProbe }
}

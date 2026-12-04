import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { chromium } from 'playwright-core'
import type { Schema_EvidenceTypeResolveResponse } from '../../generated/discovery.ts'
import { startLiveEnvironment, type LiveEnvironment } from './harness.ts'
import { liveManifestEnv, type LiveManifest } from './manifest.ts'

interface BrowserLiveApi {
  checkUnauthenticatedSession(): Promise<{ status: number; reason: string; outcomeUnknown: boolean }>
  checkAuthenticatedMatrix(crossOriginBregUrl: string): Promise<{
    results: Record<string, Record<string, number>>
    discoveryResolution: { status: number; data: Schema_EvidenceTypeResolveResponse }
    boundaries: {
      serverClientRefused: boolean
      mcpRefused: boolean
      crossOriginRefused: boolean
      unpublished: Record<string, number>
    }
  }>
  checkEvidenceSession(): Promise<{ status: number; definitions: number }>
}

async function runBrowserSuite(manifest: LiveManifest): Promise<void> {
  const browser = await chromium.launch({ headless: true })
  try {
    const context = await browser.newContext()
    const page = await context.newPage()
    page.setDefaultTimeout(15_000)

    const authHeadersSeen: string[] = []
    const pageHeadersSeen: Record<string, string | undefined> = {}
    const pageErrors: string[] = []

    page.on('pageerror', error => {
      pageErrors.push(error.message)
    })
    page.on('request', request => {
      const url = request.url()
      if (!url.startsWith(manifest.browser.gatewayOrigin)) return
      const headers = request.headers()
      if (headers.authorization) authHeadersSeen.push(url)
      if (url.includes('/api/')) {
        pageHeadersSeen[new URL(url).pathname] = headers['registry-client']
      }
    })

    // 1. Before sign-in, page mode must receive `sign-in-expired` from registry-session.
    await page.goto(manifest.browser.staffPageUrl, { waitUntil: 'networkidle' })
    const unauthenticated = await page.evaluate(async () => {
      const api = (window as unknown as { __registryLive: BrowserLiveApi }).__registryLive
      return api.checkUnauthenticatedSession()
    })
    assert.deepEqual(unauthenticated, {
      status: 401,
      reason: 'sign-in-expired',
      outcomeUnknown: false,
    })

    // 2. Establish a real managed session through registry-session OIDC sign-in.
    await page.goto(manifest.browser.signInUrl, { waitUntil: 'networkidle' })
    await page.waitForURL(url => url.href === manifest.browser.staffPageUrl)
    await page.waitForFunction(() => Boolean((window as unknown as { __registryLive?: BrowserLiveApi }).__registryLive))

    // Confirm the HttpOnly host-only session cookie is present in the browser jar.
    // Playwright's URL filter excludes Secure cookies on http://127.0.0.1 even
    // though Chromium stores and sends them on loopback, so read the full jar
    // and match by host and name.
    const gatewayHost = new URL(manifest.browser.gatewayOrigin).hostname
    const cookies = await context.cookies()
    const sessionCookie = cookies.find(cookie => cookie.name === '__Host-registry-session' && cookie.domain === gatewayHost)
    assert.ok(sessionCookie, 'Expected __Host-registry-session cookie after OIDC sign-in')
    assert.equal(sessionCookie.httpOnly, true)
    assert.equal(sessionCookie.secure, true)
    assert.equal(sessionCookie.sameSite, 'Lax')
    assert.equal(sessionCookie.path, '/')

    // 3. Run all browser-supported reads and explicit non-applicable boundary checks.
    const outcome = await page.evaluate(async (crossOriginUrl: string) => {
      const api = (window as unknown as { __registryLive: BrowserLiveApi }).__registryLive
      return api.checkAuthenticatedMatrix(crossOriginUrl)
    }, manifest.browser.crossOriginBregUrl)

    assert.equal(outcome.results.breg?.status, 200)
    assert.equal(outcome.results.casework?.status, 200)
    assert.equal(outcome.results.documents?.status, 200)
    assert.equal(outcome.results.scheduling?.status, 200)
    assert.equal(outcome.results.discovery?.status, 200)
    const { status, data } = outcome.discoveryResolution
    assert.equal(status, 200)
    assert.equal(data.requirementId, 'urn:example:requirement:adult-status')
    assert.equal(data.jurisdiction, 'urn:example:jurisdiction')
    assert.deepEqual(data.alternatives, [{
      mappingId: 'urn:example:mapping:adult-status',
      mappingAuthorityId: 'urn:example:mapping-authority',
      evidenceTypeListId: 'urn:example:evidence-type-list:adult-status',
      evidenceTypeIds: ['urn:example:evidence-type:adult-status'],
    }])

    assert.equal(outcome.boundaries.serverClientRefused, true)
    assert.equal(outcome.boundaries.mcpRefused, true)
    assert.equal(outcome.boundaries.crossOriginRefused, true)

    // 4. Sign in under the separate Evidence sign-in kind (respecting
    //    registry-session's 4-audience limit per sign-in kind) and verify Evidence.
    await page.goto(manifest.browser.evidenceSignInUrl, { waitUntil: 'networkidle' })
    await page.waitForURL(url => url.href === manifest.browser.evidencePageUrl)
    await page.waitForFunction(() => Boolean((window as unknown as { __registryLive?: BrowserLiveApi }).__registryLive))
    const evidenceOutcome = await page.evaluate(async () => {
      const api = (window as unknown as { __registryLive: BrowserLiveApi }).__registryLive
      return api.checkEvidenceSession()
    })
    assert.equal(evidenceOutcome.status, 200)
    assert.ok(evidenceOutcome.definitions > 0)

    // Verify browser sent zero Authorization headers, sent `Registry-Client: page`
    // on session-guarded reads, and omitted `Registry-Client` on anonymous Discovery.
    assert.deepEqual(authHeadersSeen, [], 'Browser must never send an Authorization header')
    assert.equal(pageHeadersSeen['/api/breg/v1/records/contacts'], 'page')
    assert.equal(pageHeadersSeen['/api/casework/v1/review-policies'], 'page')
    assert.equal(pageHeadersSeen['/api/documents/v1/document-policies'], 'page')
    assert.equal(pageHeadersSeen['/api/scheduling/v1/offerings'], 'page')
    assert.equal(pageHeadersSeen['/api/evidence/v1/evidence-definitions'], 'page')
    assert.equal(pageHeadersSeen['/api/discovery/v1/services'], undefined)
    const discoveryResolvePath = '/api/discovery/v1/evidence-types/resolve'
    assert.ok(Object.hasOwn(pageHeadersSeen, discoveryResolvePath), 'Expected a Discovery resolution request')
    assert.equal(pageHeadersSeen[discoveryResolvePath], undefined)
    assert.deepEqual(pageErrors, [], `Unexpected browser page errors: ${pageErrors.join('; ')}`)

    await context.close()
  } finally {
    await browser.close()
  }
}

const manifestPath = process.env[liveManifestEnv]

test('[browser/chromium] managed session reads and server-only boundaries', async () => {
  if (manifestPath) {
    const manifest = JSON.parse(readFileSync(manifestPath, 'utf8')) as LiveManifest
    await runBrowserSuite(manifest)
    return
  }
  let env: LiveEnvironment | undefined
  env = await startLiveEnvironment()
  try {
    await runBrowserSuite(env.manifest)
  } finally {
    await env.stop()
  }
})

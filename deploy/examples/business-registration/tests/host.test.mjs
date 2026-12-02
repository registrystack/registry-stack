import assert from 'node:assert/strict'
import { mkdtemp, mkdir, writeFile, rm, symlink } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { bundleDigest, startHost } from '../host.mjs'

async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'reference-host-test-'))
  t.after(() => rm(root, { recursive: true }))
  await mkdir(join(root, 'functions'))
  await mkdir(join(root, 'project/web/dist'), { recursive: true })
  const manifest = {
    product: { id: 'businesses', profile: 'business-registrar' },
    functions: ['register-business'],
    staticOutput: 'project/web/dist',
  }
  await writeFile(join(root, 'manifest.json'), JSON.stringify(manifest))
  await writeFile(join(root, 'functions/register-business.mjs'), `
    export default ({ products }) => request => {
      if (products.businesses.baseUrl !== 'http://127.0.0.1:8100') throw new Error('Wrong upstream')
      return Response.json({ caller: request.headers.get('authorization') === 'Bearer synthetic.caller.token' })
    }
  `)
  for (const name of ['index.html', 'app.js', 'service.css']) {
    await writeFile(join(root, 'project/web/dist', name), name)
  }
  return root
}

test('loads the checked bundle and serves only the declared function and page assets', async t => {
  const root = await fixture(t)
  const host = await startHost(root, await bundleDigest(root), { functionsPort: 0, pagesPort: 0 })
  t.after(host.close)
  const route = host.functionsOrigin + '/functions/register-business'
  const headers = { authorization: 'Bearer synthetic.caller.token' }

  assert.equal((await fetch(route, { method: 'POST' })).status, 401)
  assert.equal((await fetch(route, { method: 'POST', headers: { authorization: 'Bearer a, Bearer b' } })).status, 401)
  assert.equal((await fetch(route, { headers })).status, 405)
  assert.equal((await fetch(route + '?unexpected=true', { method: 'POST', headers })).status, 404)
  assert.deepEqual(await (await fetch(route, { method: 'POST', headers })).json(), { caller: true })
  assert.equal((await fetch(route, { method: 'POST', headers, body: 'x'.repeat(32_769) })).status, 413)

  const page = await fetch(host.pagesOrigin)
  assert.equal((await page.text()), 'index.html')
  assert.equal(page.headers.get('content-type'), 'text/html; charset=utf-8')
  assert.equal(page.headers.get('x-content-type-options'), 'nosniff')
  assert.equal(
    page.headers.get('content-security-policy'),
    "default-src 'self'; base-uri 'none'; frame-ancestors 'none'",
  )
  assert.equal((await fetch(host.pagesOrigin + '/app.js', { method: 'HEAD' })).status, 200)
  assert.equal((await fetch(host.pagesOrigin + '/app.js', { method: 'POST' })).status, 405)
  for (const path of ['/manifest.json', '/functions/register-business.mjs', '/project/web/dist/index.html']) {
    assert.equal((await fetch(host.pagesOrigin + path)).status, 404)
  }
})

test('refuses changed bundles before importing function code', async t => {
  const root = await fixture(t)
  const expected = await bundleDigest(root)
  await writeFile(join(root, 'functions/register-business.mjs'), 'throw new Error("never import this")')
  await assert.rejects(startHost(root, expected), /bundle digest differs/)
})

test('refuses files that resolve outside the bundle', async t => {
  const root = await fixture(t)
  const file = join(root, 'project/web/dist/app.js')
  await rm(file)
  await symlink('/etc/hosts', file)
  await assert.rejects(bundleDigest(root), /leaves the bundle/)
})

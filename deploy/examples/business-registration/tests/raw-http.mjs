// Shared raw node:http and deterministic payload helpers for function host tests.
// Plain node:http requests avoid fetch's automatic Accept-Encoding injection and
// response decompression so tests observe exact wire headers and bytes.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { request as httpRequest } from 'node:http'

// One request over plain node:http returning the raw status, wire headers and body bytes.
export function rawHttpRequest(url, { method = 'POST', headers = {}, body } = {}) {
  const bodyless = method === 'GET' || method === 'HEAD'
  const payload = bodyless || body === undefined || body === null ? undefined
    : Buffer.isBuffer(body) ? body : Buffer.from(body)
  const wireHeaders = { ...headers }
  if (payload !== undefined && !Object.keys(wireHeaders).some(name => name.toLowerCase() === 'content-length')) {
    wireHeaders['content-length'] = String(payload.byteLength)
  }
  return new Promise((resolve, reject) => {
    const request = httpRequest(url, { method, headers: wireHeaders, agent: false }, response => {
      const chunks = []
      response.on('data', chunk => chunks.push(chunk))
      response.on('end', () => resolve({
        status: response.statusCode,
        headers: response.headers,
        body: Buffer.concat(chunks),
      }))
      response.on('error', error => {
        request.destroy()
        reject(error)
      })
    })
    request.on('error', reject)
    if (payload !== undefined) request.end(payload)
    else request.end()
  })
}

// Compare raw wire payloads without printing binary or compressed bytes on failure.
export function assertRawBytesEqual(actual, expected, label) {
  const actualBytes = Buffer.isBuffer(actual) ? actual : Buffer.from(actual.buffer, actual.byteOffset, actual.byteLength)
  const expectedBytes = Buffer.isBuffer(expected) ? expected : Buffer.from(expected.buffer, expected.byteOffset, expected.byteLength)
  assert.equal(actualBytes.length, expectedBytes.length, `${label}: raw wire byte length mismatch`)
  const actualDigest = createHash('sha256').update(actualBytes).digest('hex')
  const expectedDigest = createHash('sha256').update(expectedBytes).digest('hex')
  assert.equal(actualDigest, expectedDigest, `${label}: raw wire sha256 mismatch`)
  assert.equal(Buffer.compare(actualBytes, expectedBytes), 0, `${label}: raw wire bytes differ`)
}

// Deterministic bytes for encoded-answer tests: a linear congruential stream when a seed is
// supplied (so incompressible payloads match byte-for-byte across calls and hosts) and repeated
// 'x' otherwise.
export function deterministicBytes(size, seed) {
  const bytes = Buffer.allocUnsafe(size)
  if (seed === undefined) {
    bytes.fill(120)
    return bytes
  }
  let state = seed >>> 0
  for (let index = 0; index < size; index++) {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0
    bytes[index] = state >>> 24
  }
  return bytes
}

// The reviewed-source journey's checks over what reached Casework and the
// token test it applies to what reached the browser.
import assert from 'node:assert/strict'
import test from 'node:test'
import { pairViolations, shapeOf } from './source-pairs.mjs'
import { holdsToken } from './tokens.mjs'

const shapes = [
  { method: 'GET', path: '/v1/review-tasks' },
  { method: 'GET', path: '/v1/review-tasks/{taskId}/context' },
  { method: 'POST', path: '/v1/review-tasks/{taskId}/decisions' },
]
const id = '0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d'
const call = (method, path, sourceProfile = null, sourceAuthorization = null) =>
  ({ method, path, sourceProfile, sourceAuthorization })

test('a shape matches its method and path with a lower-case UUID, any query', () => {
  assert.ok(shapeOf(shapes, 'GET', `/v1/review-tasks/${id}/context?accessProfile=staff`))
  assert.ok(shapeOf(shapes, 'GET', '/v1/review-tasks?queue=reviews'))
  assert.equal(shapeOf(shapes, 'GET', `/v1/review-tasks/${id.toUpperCase()}/context`), undefined)
  assert.equal(shapeOf(shapes, 'POST', `/v1/review-tasks/${id}/context`), undefined)
  assert.equal(shapeOf(shapes, 'GET', `/v1/review-tasks/${id}/context/extra`), undefined)
  assert.equal(shapeOf(shapes, 'GET', '/v1/review-tasks/not-a-uuid/context'), undefined)
  assert.equal(shapeOf(shapes, 'get', '/v1/review-tasks'), undefined)
})

test('the pair comes whole on every shape call and never elsewhere', () => {
  assert.deepEqual(pairViolations([
    call('GET', `/v1/review-tasks/${id}/context?accessProfile=staff`, 'reviewer', 'B'),
    call('GET', `/v1/review-tasks/${id.toUpperCase()}/context?accessProfile=staff`),
    call('GET', '/v1/directory?accessProfile=administrator'),
  ], shapes, 'reviewer'), [])
  const violations = pairViolations([
    call('GET', `/v1/review-tasks/${id}/context`),
    call('GET', '/v1/review-tasks', 'reviewer', null),
    call('POST', `/v1/review-tasks/${id}/decisions`, 'other', 'B'),
    call('GET', '/v1/directory', null, 'B'),
    call('GET', `/v1/review-tasks/${id.toUpperCase()}/context`, 'reviewer', 'B'),
  ], shapes, 'reviewer')
  assert.deepEqual(violations.map(item => item.reason), [
    'shape call without the pair', 'shape call without the pair', 'shape call with another profile',
    'source header off the sender shapes', 'source header off the sender shapes',
  ])
})

test('a token is found in a header or body without being returned', () => {
  const jwt = ['eyJhbGciOiJFUzI1NiJ9', 'eyJzdWIiOiJzeW50aGV0aWMifQ', 'c2lnbmF0dXJlLXN5bnRoZXRpYw'].join('.')
  assert.equal(holdsToken('{"ok":true}'), false)
  assert.equal(holdsToken(`{"token":"${jwt}"}`), true)
  assert.equal(holdsToken('authorization: Bearer abcdefghijklmnopqrstuvwxyz'), true)
})

import { randomUUID } from 'node:crypto'

export const callPage = (page, path, { method = 'GET', body, match } = {}) =>
  page.evaluate(async ({ path, method, body, match, key }) => {
    const response = await fetch(path, {
      cache: 'no-store', method,
      headers: {
        'Registry-Client': 'page',
        ...(method === 'POST' ? { 'Idempotency-Key': key } : {}),
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
        ...(match === undefined ? {} : { 'If-Match': match }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    })
    return { status: response.status, body: await response.json(), etag: response.headers.get('etag') }
  }, { path, method, body, match, key: randomUUID() })

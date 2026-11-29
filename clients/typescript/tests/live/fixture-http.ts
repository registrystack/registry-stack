// Match the listener convention of the owned fixtures and rstack dev products.
export function fixtureOrigin(value: unknown): string {
  if (typeof value === 'string' && /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/u.test(value)) {
    const url = URL.parse(value)
    if (url?.origin === value && url.port !== '') return value
  }
  throw new Error('Expected a numeric loopback HTTP fixture origin with an assigned port')
}

export function fetchFixtureStats(origin: unknown): Promise<Response> {
  return fetch(fixtureOrigin(origin) + '/__stats', { redirect: 'error' })
}

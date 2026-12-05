import { createPublicKey, verify } from 'node:crypto'

const compact = /^Bearer ([A-Za-z0-9_-]+)[.]([A-Za-z0-9_-]+)[.]([A-Za-z0-9_-]+)$/u
const runIdentifier = /^[a-zA-Z0-9_-]{1,128}$/u
const idTokenClaims = ['nonce', 'at_hash', 'c_hash', 's_hash']
const clockLeeway = 30

// The run issuer signs only ES256 and publishes exactly one key.
export function machineCaller({ issuer, audience, jwk, functions }) {
  const key = createPublicKey({ key: jwk, format: 'jwk' })
  return (name, authorization) => {
    if (authorization?.length !== 1 || authorization[0].length > 8192) return undefined
    const parts = compact.exec(authorization[0])
    if (parts === null) return undefined
    const [, headerBytes, payloadBytes, signature] = parts
    const decode = value => JSON.parse(Buffer.from(value, 'base64url').toString('utf8'))
    try {
      const header = decode(headerBytes)
      if (header.alg !== 'ES256' || header.typ !== 'at+jwt' || (jwk.kid !== undefined && header.kid !== jwk.kid)
        || Object.hasOwn(header, 'crit') || Object.hasOwn(header, 'b64')) return undefined
      if (!verify('sha256', Buffer.from(headerBytes + '.' + payloadBytes),
        { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url'))) return undefined
      const claims = decode(payloadBytes)
      const client = claims.azp ?? claims.client_id
      if (typeof client !== 'string' || client.length === 0 || (Object.hasOwn(claims, 'azp') && claims.azp !== client)
        || (Object.hasOwn(claims, 'client_id') && claims.client_id !== client)) return undefined
      const entry = Object.hasOwn(functions, name) ? functions[name] : undefined
      if (!entry || !Object.hasOwn(entry, client)) return undefined
      const exactAudience = claims.aud === audience || (Array.isArray(claims.aud) && claims.aud.length === 1 && claims.aud[0] === audience)
      const now = Math.floor(Date.now() / 1000)
      if (claims.iss !== issuer || !exactAudience || claims.registry_actor_kind !== 'service'
        || !Number.isSafeInteger(claims.iat) || !Number.isSafeInteger(claims.exp) || claims.exp < now - clockLeeway
        || claims.iat < 0 || claims.iat > now + clockLeeway || claims.exp <= claims.iat || claims.exp - claims.iat > 300 + clockLeeway
        || (Object.hasOwn(claims, 'nbf') && (!Number.isSafeInteger(claims.nbf) || claims.nbf < 0 || claims.nbf > now + clockLeeway))
        || typeof claims.scope !== 'string' || !claims.scope.split(' ').includes('function:' + name)
        || idTokenClaims.some(name => Object.hasOwn(claims, name)) || (typeof claims.typ === 'string' && claims.typ.toUpperCase() === 'ID')
        || Object.keys(claims).some(name => name === 'act' || name === 'may_act' || name.startsWith('registry_grant_'))) return undefined
      return { client, ...entry[client] }
    } catch {
      return undefined
    }
  }
}

export const coordinatorHeaders = ['registry-run-id', 'registry-run-step', 'registry-run-attempt', 'registry-run-timeout']

export function coordinatorRun(headers) {
  const values = coordinatorHeaders.map(name => headers[name])
  if (values.some(value => value?.length !== 1)) return undefined
  const [[id], [step], [attempt], [timeout]] = values
  if (!runIdentifier.test(id) || !runIdentifier.test(step) || !/^[0-9]+$/u.test(attempt) || !/^[0-9]+$/u.test(timeout)) return undefined
  const attemptNumber = Number(attempt)
  const milliseconds = BigInt(timeout)
  if (attemptNumber === 0 || attemptNumber > 0xffffffff || milliseconds > 0xffff_ffff_ffff_ffffn) return undefined
  return { id, step, attempt: attemptNumber, timeout: Number(milliseconds > 200n ? milliseconds - 200n : 0n) }
}

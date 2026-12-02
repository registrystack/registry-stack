import { setTimeout as pause } from 'node:timers/promises'

const issuer = 'https://identity.reference.test:9443'
const jwksUrl = issuer + '/oauth2/jwks'

async function get(url) {
  const response = await fetch(url, { signal: AbortSignal.timeout(1500), redirect: 'error' })
  if (!response.ok) throw new Error('HTTP ' + response.status)
  return response.json()
}

async function waitForIssuer() {
  const deadline = Date.now() + 30_000
  let failure
  do {
    try {
      const discovery = await get(issuer + '/.well-known/openid-configuration')
      if (discovery.issuer === issuer && discovery.jwks_uri === jwksUrl) {
        const { keys } = await get(jwksUrl)
        if (Array.isArray(keys) && keys.length > 0) return true
        failure = 'signing keys missing'
      } else {
        failure = 'unexpected discovery metadata'
      }
    } catch (error) {
      failure = error.cause?.code ?? error.name
    }
    await pause(500)
  } while (Date.now() < deadline)
  console.error('The reference issuer did not become ready: ' + failure)
  return false
}

if (!(await waitForIssuer())) process.exitCode = 1

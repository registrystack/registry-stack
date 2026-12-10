import * as http from 'node:http'
import { isIPv4 } from 'node:net'
import { EnvHttpProxyAgent, setGlobalDispatcher } from 'undici'

const relayHost = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?[.])*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u
const relayPort = /^[1-9][0-9]{0,4}$/u

function isBlockedIpv4(host) {
  const [first, second] = host.split('.').map(Number)
  return first === 0
    || first === 127
    || first >= 224
    || (first === 169 && second === 254)
    || host === '168.63.129.16'
    || host === '100.100.100.200'
}

export function isValidRelayHost(host) {
  if (typeof host !== 'string' || host.length === 0 || host.length > 253 || !relayHost.test(host)) {
    return false
  }
  if (isIPv4(host)) {
    return !isBlockedIpv4(host)
  }
  const labels = host.split('.')
  const last = labels[labels.length - 1]
  // Refuse numeric and hexadecimal IPv4 shorthands as well as loopback and metadata names.
  if (/^[0-9]+$/u.test(last) || /^0x[0-9a-f]*$/u.test(last)) {
    return false
  }
  if (host === 'localhost' || host.endsWith('.localhost') || host === 'metadata' || host.startsWith('metadata.')) {
    return false
  }
  return true
}

function checkedRelayExemption(entry) {
  if (typeof entry !== 'string') {
    throw new Error('Give each mapped connection relay exemption as host:port.')
  }
  const colon = entry.indexOf(':')
  if (colon <= 0 || colon !== entry.lastIndexOf(':')) {
    throw new Error('Give each mapped connection relay exemption as a name or IPv4 address with a port.')
  }
  const host = entry.slice(0, colon)
  const port = entry.slice(colon + 1)
  if (!isValidRelayHost(host) || !relayPort.test(port) || Number(port) > 65_535) {
    throw new Error('Mapped connection relay exemption must name a valid non-loopback host and port.')
  }
  return `${host}:${port}`
}

let restoreHttpProxy

export function configureEgressProxy(relays = [], {
  productsDoor = process.env.REGISTRY_FUNCTIONS_PRODUCTS_URL ?? '',
  proxy = process.env.REGISTRY_FUNCTIONS_EGRESS_PROXY,
} = {}) {
  if (/^\[[^\]]*:[^\]]*\]/u.test(productsDoor)) {
    throw new Error('REGISTRY_FUNCTIONS_PRODUCTS_URL: use a name or an IPv4 address for the products door.')
  }
  if (!proxy) return
  if (typeof http.setGlobalProxyFromEnv !== 'function') {
    throw new Error('Configuring the function egress proxy requires a Node 24 release with http.setGlobalProxyFromEnv.')
  }
  const url = URL.canParse(proxy) ? new URL(proxy) : null
  if (!url || !['http:', 'https:'].includes(url.protocol) || url.origin !== proxy) {
    throw new Error('Give the function egress proxy as an HTTP or HTTPS origin.')
  }
  const exemptions = new Set()
  // An HTTP request over a Unix socket needs no proxy exemption.
  if (productsDoor && !productsDoor.startsWith('unix:')) {
    exemptions.add(productsDoor)
  }
  for (const relay of relays) {
    exemptions.add(checkedRelayExemption(relay))
  }
  const noProxy = [...exemptions].join(',')
  delete process.env.http_proxy
  delete process.env.https_proxy
  delete process.env.no_proxy
  process.env.HTTP_PROXY = proxy
  process.env.HTTPS_PROXY = proxy
  process.env.NO_PROXY = noProxy
  restoreHttpProxy?.()
  restoreHttpProxy = http.setGlobalProxyFromEnv(process.env)

  // Forward HTTP in the clear through the proxy. Reserve CONNECT for HTTPS.
  setGlobalDispatcher(new EnvHttpProxyAgent({
    httpProxy: proxy,
    httpsProxy: proxy,
    noProxy,
    proxyTunnel: false,
  }))
}

configureEgressProxy()

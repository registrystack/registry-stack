import { EnvHttpProxyAgent, setGlobalDispatcher } from 'undici'

const proxy = process.env.REGISTRY_FUNCTIONS_EGRESS_PROXY
const url = proxy && URL.canParse(proxy) ? new URL(proxy) : null
if (!url || !['http:', 'https:'].includes(url.protocol) || url.origin !== proxy) {
  throw new Error('Give the function egress proxy as an HTTP or HTTPS origin.')
}

// Forward HTTP in the clear through the proxy. Reserve CONNECT for HTTPS.
setGlobalDispatcher(new EnvHttpProxyAgent({
  httpProxy: proxy,
  httpsProxy: proxy,
  noProxy: process.env.NO_PROXY,
  proxyTunnel: false,
}))

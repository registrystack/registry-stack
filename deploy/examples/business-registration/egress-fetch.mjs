import { setGlobalProxyFromEnv } from 'node:http'
import { EnvHttpProxyAgent, setGlobalDispatcher } from 'undici'

const productsDoor = process.env.REGISTRY_FUNCTIONS_PRODUCTS_URL ?? ''
if (/^\[[^\]]*:[^\]]*\]/u.test(productsDoor)) {
  throw new Error('REGISTRY_FUNCTIONS_PRODUCTS_URL: use a name or an IPv4 address for the products door.')
}

const proxy = process.env.REGISTRY_FUNCTIONS_EGRESS_PROXY
if (proxy) {
  const url = URL.canParse(proxy) ? new URL(proxy) : null
  if (!url || !['http:', 'https:'].includes(url.protocol) || url.origin !== proxy) {
    throw new Error('Give the function egress proxy as an HTTP or HTTPS origin.')
  }
  // An HTTP request over a Unix socket needs no proxy exemption.
  const noProxy = productsDoor.startsWith('unix:') ? '' : productsDoor
  delete process.env.http_proxy
  delete process.env.https_proxy
  delete process.env.no_proxy
  process.env.HTTP_PROXY = proxy
  process.env.HTTPS_PROXY = proxy
  process.env.NO_PROXY = noProxy
  setGlobalProxyFromEnv(process.env)

  // Forward HTTP in the clear through the proxy. Reserve CONNECT for HTTPS.
  setGlobalDispatcher(new EnvHttpProxyAgent({
    httpProxy: proxy,
    httpsProxy: proxy,
    noProxy,
    proxyTunnel: false,
  }))
}

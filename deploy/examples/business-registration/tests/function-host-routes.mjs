// The routes out of the function host's namespace. The host mounts no relay
// socket, so it reaches only its relay's loopback listeners. Function code is
// adopter code: a route to a product is listed here on purpose, or not at all,
// and so is where the products' relay forwards each one.
import assert from 'node:assert/strict'
import { posix } from 'node:path'

// Each route as [where the host connects, where its relay forwards].
export const allowedFunctionHostRoutes = [['127.0.0.1:8130', 'pipe:/run/registry/doors/functions/functions.sock']]
// The products' relay forwards that socket to BReg only.
export const gatewayRegistrySocket = '/run/products-relay/registry.sock'
export const allowedGatewayRegistryRoutes = [[`pipe:${gatewayRegistrySocket}`, '127.0.0.1:8100']]

// Envoy picks each filter by the type of its typed_config. Its name is free text.
const TCP_PROXY = 'type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy'
const HTTP_CONNECTION_MANAGER =
  'type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager'
const ROUTER = 'type.googleapis.com/envoy.extensions.filters.http.router.v3.Router'
const filterType = filter => filter.typed_config?.['@type']
// A socket file directly in the relay directory, which the function host does not mount. Any
// other pipe may be reachable from the host's namespace: an abstract socket, named with `@` or
// a null byte, belongs to the network namespace the host shares with its relay.
const relaySocket = /^\/run\/relay\/[a-z0-9][a-z0-9-]*\.sock$/u

// A pipe path as the kernel resolves it, so `/run/relay/./x.sock` and `/run/relay//x.sock` are
// `/run/relay/x.sock`. Every pipe is compared in this form.
const pipePath = path => posix.normalize(path)

const place = address => {
  if (address?.pipe) return `pipe:${pipePath(address.pipe.path)}`
  assert.ok(address?.socket_address, 'every address is a pipe or a socket address')
  return `${address.socket_address.address}:${address.socket_address.port_value}`
}

// Every cluster a filter can send a connection or request to.
function filterClusters(listener, filter) {
  const config = filter.typed_config ?? {}
  if (filterType(filter) === TCP_PROXY) {
    if (config.weighted_clusters) return config.weighted_clusters.clusters.map(item => item.name)
    assert.ok(config.cluster, `${listener.name} names its TCP proxy cluster`)
    return [config.cluster]
  }
  assert.equal(filterType(filter), HTTP_CONNECTION_MANAGER, `${listener.name} uses a filter the route check reads`)
  assert.ok(config.route_config, `${listener.name} routes from a static route configuration`)
  // Virtual hosts served over VHDS add routes the static configuration does not list.
  assert.equal(config.route_config.vhds, undefined, `${listener.name} discovers no virtual hosts`)
  // Any other HTTP filter, such as an external authorization check, may call a cluster itself.
  for (const http of config.http_filters ?? []) {
    assert.equal(filterType(http), ROUTER, `${listener.name} uses only the router HTTP filter`)
  }
  return (config.route_config.virtual_hosts ?? []).flatMap(host => (host.routes ?? []).flatMap(entry => {
    // A redirect or direct response sends nothing upstream.
    if (!entry.route) return []
    // A mirrored request goes to its own cluster as well.
    const mirrors = (entry.route.request_mirror_policies ?? []).map(policy => policy.cluster)
    if (entry.route.weighted_clusters) {
      return [...entry.route.weighted_clusters.clusters.map(item => item.name), ...mirrors]
    }
    assert.ok(entry.route.cluster, `${listener.name} routes each request to a named cluster`)
    return [entry.route.cluster, ...mirrors]
  }))
}

// Every address of every endpoint of a static cluster.
function clusterEndpoints(clusters, name) {
  const cluster = clusters.find(item => item.name === name)
  assert.ok(cluster, `the relay defines the ${name} cluster`)
  // An extension cluster type replaces the discovery type and picks its own endpoints.
  assert.ok((cluster.type ?? 'STATIC') === 'STATIC' && cluster.cluster_type === undefined, `${name} is a static cluster`)
  assert.ok(cluster.load_assignment, `${name} lists its endpoints`)
  return cluster.load_assignment.endpoints.flatMap(locality => locality.lb_endpoints.flatMap(item => [
    item.endpoint?.address, ...(item.endpoint?.additional_addresses ?? []).map(extra => extra.address),
  ].map(place)))
}

// Every filter chain of a listener, its default chain included.
const chainsOf = listener => [...(listener.filter_chains ?? []),
  ...(listener.default_filter_chain ? [listener.default_filter_chain] : [])]

// Every cluster the relay defines is one a listener's route reaches. Anything else that names a
// cluster, such as an access log or tracing sink, a virtual host's mirror policy or an upgrade's
// filters, sends where the route walk does not read, so it finds no cluster of its own.
function assertEveryClusterRouted({ listeners, clusters }) {
  const routed = new Set(listeners.flatMap(listener => chainsOf(listener).flatMap(chain =>
    (chain.filters ?? []).flatMap(filter => filterClusters(listener, filter)))))
  for (const cluster of clusters) {
    assert.ok(routed.has(cluster.name), `a listener's route reaches the ${cluster.name} cluster`)
  }
}

// Each route as [listener name, where it listens, where it forwards], through
// every address, filter chain, filter, route and endpoint of the listeners of
// a relay's static_resources that `listens` selects, in listener order.
function routesFrom({ listeners, clusters }, listens) {
  const routes = []
  for (const listener of listeners) {
    const addresses = [listener.address, ...(listener.additional_addresses ?? []).map(item => item.address)]
    const selected = addresses.map(place).filter(listens)
    if (selected.length === 0) continue
    for (const chain of chainsOf(listener)) {
      for (const filter of chain.filters ?? []) {
        for (const name of filterClusters(listener, filter)) {
          for (const target of clusterEndpoints(clusters, name)) {
            for (const listen of selected) routes.push([listener.name, listen, target])
          }
        }
      }
    }
  }
  assertEveryClusterRouted({ listeners, clusters })
  return routes
}

// Each [where it listens, where it forwards] pair, sorted and without repeats.
const pairs = routes => [...new Set(routes.map(([, listen, target]) => JSON.stringify([listen, target])))]
  .sort().map(route => JSON.parse(route))

// Every route of every listener of a relay.
export const relayRoutes = resources => routesFrom(resources, () => true)

// The function relay forwards connections only: every filter of every listener is a TCP proxy.
function assertTcpOnly({ listeners }) {
  for (const listener of listeners) {
    for (const chain of chainsOf(listener)) {
      for (const filter of chain.filters ?? []) {
        assert.equal(filterType(filter), TCP_PROXY, `${listener.name} only proxies TCP connections`)
      }
    }
  }
}

const inRelayDirectory = listen => listen.startsWith('pipe:') && (relaySocket.test(listen.slice('pipe:'.length)) || listen === 'pipe:/run/registry/functions/host.sock')

// Each route through every address of a function relay the host's namespace can reach: every
// address but a socket file in the relay directory.
export const functionHostRoutes = resources => {
  assertTcpOnly(resources)
  return pairs(routesFrom(resources, listen => !inRelayDirectory(listen)))
}

// Each route through every other address of a function relay: its socket files in the relay
// directory, which the products' side reaches.
export const relaySocketRoutes = resources => {
  assertTcpOnly(resources)
  return pairs(routesFrom(resources, inRelayDirectory))
}

// Each route through every listener bound on the socket at `path`.
export const socketRoutes = (resources, path) => pairs(routesFrom(resources,
  listen => listen === `pipe:${pipePath(path)}`))

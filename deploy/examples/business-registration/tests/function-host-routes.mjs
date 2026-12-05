// The routes out of the function host's namespace. The host mounts no relay
// socket, so it reaches only its relay's loopback listeners. Function code is
// adopter code: a route to a product is listed here on purpose, or not at all.
import assert from 'node:assert/strict'

// Each route as [where the host connects, where its relay forwards].
export const allowedFunctionHostRoutes = [['127.0.0.1:8100', 'pipe:/run/relay/function-registry.sock']]

const place = address => address.pipe
  ? `pipe:${address.pipe.path}`
  : `${address.socket_address.address}:${address.socket_address.port_value}`

// Each loopback listener in a function relay's static_resources, as a route.
export function functionHostRoutes({ listeners, clusters }) {
  return listeners.filter(listener => listener.address.socket_address).map(listener => {
    const proxy = listener.filter_chains[0].filters[0].typed_config
    const cluster = clusters.find(item => item.name === proxy.cluster)
    assert.ok(cluster, `${listener.name} forwards through a TCP proxy cluster`)
    return [place(listener.address), place(cluster.load_assignment.endpoints[0].lb_endpoints[0].endpoint.address)]
  })
}

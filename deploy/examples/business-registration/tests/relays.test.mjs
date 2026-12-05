// Check the recipe's Envoy relays: the function host's namespace reaches only
// BReg, and the products' namespace reaches only the host's Coordinator
// listener, which admits only the function host key.
// REFERENCE_YAML_MODULE names the yaml package entry point, as for the other
// recipe tests.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { allowedFunctionHostRoutes, functionHostRoutes } from './function-host-routes.mjs'

const yamlModule = process.env.REFERENCE_YAML_MODULE

// Each relay as [listener name, where it listens, where it forwards].
function relays(parse, file) {
  const { listeners, clusters } = parse(readFileSync(new URL(`../${file}`, import.meta.url), 'utf8')).static_resources
  const place = address => address.pipe
    ? `pipe:${address.pipe.path}`
    : `${address.socket_address.address}:${address.socket_address.port_value}`
  return listeners.map(listener => {
    const proxy = listener.filter_chains[0].filters[0].typed_config
    const cluster = clusters.find(item => item.name === proxy.cluster)
    const target = cluster?.load_assignment.endpoints[0].lb_endpoints[0].endpoint.address
    if (listener.address.pipe) assert.equal(listener.address.pipe.mode, 0o600, listener.name)
    return [listener.name, place(listener.address), target ? place(target) : proxy.cluster]
  })
}

test('the function host reaches BReg through its own relay only', { skip: !yamlModule }, async () => {
  const { parse } = await import(pathToFileURL(yamlModule))
  assert.deepEqual(relays(parse, 'function-relay.yaml'), [
    ['from_pages', 'pipe:/run/relay/pages.sock', '127.0.0.1:8200'],
    ['from_functions', 'pipe:/run/relay/functions.sock', '127.0.0.1:8300'],
    ['from_coordinator', 'pipe:/run/relay/coordinator-functions.sock', '127.0.0.1:8301'],
    ['to_registry', '127.0.0.1:8100', 'pipe:/run/relay/function-registry.sock'],
  ])
  const functionRelay = parse(readFileSync(new URL('../function-relay.yaml', import.meta.url), 'utf8'))
  assert.deepEqual(functionHostRoutes(functionRelay.static_resources), allowedFunctionHostRoutes)
  assert.deepEqual(relays(parse, 'upstreams.yaml'), [
    ['from_registry', 'pipe:/run/relay/registry.sock', '127.0.0.1:8100'],
    ['from_function_host', 'pipe:/run/relay/function-registry.sock', '127.0.0.1:8100'],
    ['to_function_host', '127.0.0.1:8301', 'pipe:/run/relay/coordinator-functions.sock'],
  ])
})

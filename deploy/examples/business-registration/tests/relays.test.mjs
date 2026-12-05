// Check the recipe's Envoy relays: the function host's namespace reaches only
// BReg, the products' side of that route forwards only to BReg, and the
// products' namespace reaches only the host's Coordinator listener, which
// admits only the function host key.
// REFERENCE_YAML_MODULE names the yaml package entry point, as for the other
// recipe tests.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import {
  allowedFunctionHostRoutes, allowedFunctionRegistryRoutes, functionHostRoutes, functionRegistrySocket, relayRoutes,
  socketRoutes,
} from './function-host-routes.mjs'

const yamlModule = process.env.REFERENCE_YAML_MODULE

// Each route as [listener name, where it listens, where it forwards], through
// every address, filter chain, filter, route and endpoint.
function relays(parse, file) {
  const resources = parse(readFileSync(new URL(`../${file}`, import.meta.url), 'utf8')).static_resources
  for (const listener of resources.listeners) {
    if (listener.address.pipe) assert.equal(listener.address.pipe.mode, 0o600, listener.name)
  }
  return relayRoutes(resources)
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
  const upstreams = parse(readFileSync(new URL('../upstreams.yaml', import.meta.url), 'utf8'))
  assert.deepEqual(socketRoutes(upstreams.static_resources, functionRegistrySocket), allowedFunctionRegistryRoutes)
})

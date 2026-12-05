// The reference host forwards a browser function route only for a function
// service.yaml lets a page call, the same set the development gateway relays.
// The gateway preserves the prefix and uses one upstream for every function.

const PUBLIC_MOUNT = '/api/functions/'
const NAME = /^[a-z][a-z0-9-]*$/

const pageCallable = declaration => declaration?.callers === undefined || declaration.callers?.page !== undefined

export function declaredFunctionRoutes(service) {
  const functions = service?.functions
  const names = functions && typeof functions === 'object' && !Array.isArray(functions)
    ? Object.keys(functions).filter(name => pageCallable(functions[name]))
    : []
  if (names.length === 0 || !names.every(name => NAME.test(name))) {
    throw new Error('service.yaml must declare its browser functions under functions, each with a page caller.')
  }
  return names.map(name => PUBLIC_MOUNT + name)
}

export function functionRouteDifferences(session, declaration) {
  const declared = declaredFunctionRoutes(declaration)
  const forwarded = Object.values(session?.functions?.entries ?? {})
    .filter(entry => entry?.callers?.page !== undefined)
    .map(entry => entry.prefix)
  const moduleRoutes = (session?.modules ?? []).filter(module => module.prefix.startsWith(PUBLIC_MOUNT))
  return [
    ...moduleRoutes.map(module => 'function routed as a module: ' + module.prefix),
    ...forwarded.filter(route => !declared.includes(route)).map(route => 'forwarded but not declared: ' + route),
    ...declared.filter(route => !forwarded.includes(route)).map(route => 'declared but not forwarded: ' + route),
  ]
}

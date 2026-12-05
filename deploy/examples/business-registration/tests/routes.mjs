// The reference host forwards a browser function route only for a function
// service.yaml lets a page call, the same set the development gateway relays.
// A function without callers is a page function. BReg's own module stays at
// the product root: Session's checked product-client binding requires a module
// that rewrites to `/`.

const PUBLIC_MOUNT = '/api/functions/'
const HOST_MOUNT = '/functions/'
const CLUSTER = 'functions'
const NAME = /^[a-z][a-z0-9-]*$/

const describe = route => `${route.prefix} -> ${route.rewrite}`

const pageCallable = declaration => declaration?.callers === undefined || declaration.callers?.page !== undefined

export function declaredFunctionRoutes(service) {
  const functions = service?.functions
  const names = functions && typeof functions === 'object' && !Array.isArray(functions)
    ? Object.keys(functions).filter(name => pageCallable(functions[name]))
    : []
  if (names.length === 0 || !names.every(name => NAME.test(name))) {
    throw new Error('service.yaml must declare its browser functions under functions, each with a page caller.')
  }
  if (names.length > 1) {
    // Checked routes need one exclusive cluster each; the reference has one.
    throw new Error('Give each further function its own cluster: checked routes need one exclusive cluster per route.')
  }
  return names.map(name => ({ prefix: PUBLIC_MOUNT + name, rewrite: HOST_MOUNT + name }))
}

export function functionRouteDifferences(session, declaration) {
  const declared = declaredFunctionRoutes(declaration).map(describe)
  const forwarded = (session?.modules ?? [])
    .filter(module => module?.upstream?.cluster === CLUSTER)
    .map(module => describe({ prefix: module.prefix, rewrite: module.upstream.prefixRewrite }))
  return [
    ...forwarded.filter(route => !declared.includes(route)).map(route => 'forwarded but not declared: ' + route),
    ...declared.filter(route => !forwarded.includes(route)).map(route => 'declared but not forwarded: ' + route),
  ]
}

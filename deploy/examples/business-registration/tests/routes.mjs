// The reference host forwards a browser function route only when the preview
// declaration names that function, the same list the development gateway
// relays. BReg's own module stays at the product root: Session's checked
// product-client binding requires a module that rewrites to `/`.

const PUBLIC_MOUNT = '/api/functions/'
const HOST_MOUNT = '/functions/'
const CLUSTER = 'functions'
const NAME = /^[a-z][a-z0-9-]*$/

const describe = route => `${route.prefix} -> ${route.rewrite}`

export function declaredFunctionRoutes(declaration) {
  const names = declaration?.preview?.functions
  if (!Array.isArray(names) || names.length === 0 || !names.every(name => NAME.test(name))) {
    throw new Error('The preview declaration must name its browser functions in preview.functions.')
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

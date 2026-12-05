// The reference host forwards a browser function route only for a function
// service.yaml lets a page call, the same set the development gateway relays.
// The gateway preserves the prefix and uses one upstream for every function.

const PUBLIC_MOUNT = '/api/functions/'
const FUNCTION_HOST_CLUSTER = 'registry-session-functions'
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

// The only page a person signs in to as an applicant. Every other page is a staff page.
const APPLICANT_PAGES = new Set(['/apply/'])

// Session hands each module's upstream the person's product token. The function host's
// namespace serves the function cluster and every page cluster, so a module on any of them
// sends that token to function or page code. Each sign-in such a module admits must stay apart
// from the sign-ins of Casework modules and staff pages: never the same sign-in, never the
// same client, never a shared scope. A route that carries no product token, such as a function
// route that gets a call pass instead, is not a module and passes by construction.
export function staffTokensToFunctionHost(session) {
  const modules = session?.modules ?? []
  const signIns = session?.signIns ?? {}
  const hostClusters = new Set([FUNCTION_HOST_CLUSTER, ...(session?.pages ?? []).map(page => page?.upstream?.cluster)])
  const onFunctions = new Set(modules.filter(module => hostClusters.has(module?.upstream?.cluster))
    .flatMap(module => module.signIns ?? []))
  const staff = new Set([
    ...modules.filter(module => module?.product === 'casework').flatMap(module => module.signIns ?? []),
    ...(session?.pages ?? []).filter(page => !APPLICANT_PAGES.has(page?.prefix)).map(page => page?.signIn),
  ])
  const findings = []
  for (const name of onFunctions) {
    const own = signIns[name] ?? {}
    if (staff.has(name)) findings.push(`${name} sends a product token to the function host and reaches staff work`)
    for (const other of staff) {
      if (other === name) continue
      const theirs = signIns[other] ?? {}
      if (own.clientId !== undefined && own.clientId === theirs.clientId) {
        findings.push(`${name} shares client ${own.clientId} with ${other}`)
      }
      const shared = (own.scopes ?? []).filter(scope => (theirs.scopes ?? []).includes(scope))
      if (shared.length) findings.push(`${name} shares scope ${shared.join(', ')} with ${other}`)
    }
  }
  return findings
}

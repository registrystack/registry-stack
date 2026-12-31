export const registrarReference = {
  selected: 'businesses',
  reference: true,
  functions: { 'register-business': { method: 'POST', callerModules: ['businesses'] } },
  upstreams: {
    businesses: { GET: ['/v1/records/businesses', '/v1/records/businesses/{recordId}'] },
  },
}

// The upstreams declare the reviewed browser methods, paths and parameter names.
// Session exports module IDs, prefixes and rewrites. Envoy forwards by prefix.
// Business registration uses the reference Session config with the claim overlay.
// The delegate-invitation, medical-renewal, permit-review and task-notices modules are test layouts that mirror the
// development /registry/<projectId>/ and /api/functions/ mount convention.
// The function table and the product module inventory have separate routes.
// Session lists only asCaller modules for a function, so an asService function has none.
export const deployments = {
  'business-registration': {
    ...registrarReference,
    claim: true,
    functions: {
      ...registrarReference.functions,
      'claim-business': { method: 'POST', callerModules: [] },
    },
  },
  'delegate-invitation': {
    selected: 'people',
    functions: {
      'issue-invitation': { method: 'POST', callerModules: ['people'], roles: [] },
      'redeem-invitation': { method: 'POST', callerModules: [], roles: [] },
    },
    modules: [
      { id: 'people', product: 'breg', prefix: '/registry/people/', rewrite: '/' },
    ],
    upstreams: {
      people: {
        GET: ['/v1/records/people', '/v1/records/people/{recordId}', '/v1/records/delegations'],
        POST: ['/v1/actions/end-delegation'],
      },
    },
  },
  // The page reads release headers; the publisher function has only a machine
  // caller, so it has no page route.
  'dhis2-publisher': {
    selected: 'births',
    modules: [
      { id: 'births', product: 'breg', prefix: '/registry/births/', rewrite: '/' },
    ],
    upstreams: {
      births: {
        GET: ['/v1/statistics/births/releases'],
      },
    },
  },
  'medical-renewal': {
    selected: 'licences',
    functions: { renew: { method: 'POST', callerModules: ['licences'], roles: ['holder'] } },
    modules: [
      { id: 'licences', product: 'breg', prefix: '/registry/licences/', rewrite: '/' },
    ],
    upstreams: {
      licences: {
        GET: ['/v1/records/licences', '/v1/records/licences/{recordId}'],
        POST: ['/v1/actions/renew/target-conditions'],
      },
    },
  },
  'permit-review': {
    selected: 'permits',
    modules: [
      { id: 'permits', product: 'breg', prefix: '/registry/permits/', rewrite: '/' },
      { id: 'casework', product: 'casework', prefix: '/registry/casework/', rewrite: '/' },
    ],
    upstreams: {
      permits: {
        GET: ['/v1/records/permit-applications', '/v1/records/permit-applications/{recordId}'],
        POST: ['/v1/actions/submit-application'],
      },
      casework: {
        GET: ['/v1/review-tasks', '/v1/review-tasks/{taskId}/context'],
        POST: ['/v1/review-tasks/{taskId}/claim', '/v1/review-tasks/{taskId}/decisions'],
      },
    },
  },
  // Only Casework's signed task events reach the function, so it has no page route.
  'task-notices': {
    selected: 'permits',
    modules: [
      { id: 'permits', product: 'breg', prefix: '/registry/permits/', rewrite: '/' },
      { id: 'casework', product: 'casework', prefix: '/registry/casework/', rewrite: '/' },
    ],
    upstreams: {
      permits: {
        POST: ['/v1/actions/request-permit/proposals', '/v1/proposals/{recordId}/submit'],
      },
      casework: {
        GET: ['/v1/review-tasks', '/v1/review-tasks/{taskId}/context'],
        POST: ['/v1/review-tasks/{taskId}/claim', '/v1/review-tasks/{taskId}/decisions'],
      },
    },
  },
}

// Session's function check admits clean subpaths and identifies unknown functions with this problem.
export const sessionFunctionPaths = {
  allowed: ['/', '/items/a%20b?q=one%20two', '/urn:123', '/_internal/-slug', '/.hidden'],
  refused: ['/first//second', '/path;parameter', '/item%00name', '/item%2Fname'],
}

export const sessionFunctionNotFound = {
  type: 'https://id.registrystack.org/problems/registry-platform/session/not-found',
  title: 'Not found', status: 404, code: 'session.not-found',
}

export const sessionFunctionRefused = {
  type: 'https://id.registrystack.org/problems/registry-platform/session/refused',
  title: 'Forbidden', status: 403, code: 'session.refused',
}

// Envoy's generated CSRF policy compares the source authority first. After
// lookup, Session separately checks the full Origin on a declared function.
export function sessionFunctionWriteOrigins(origin) {
  const { host, protocol } = new URL(origin)
  const otherScheme = (protocol === 'http:' ? 'https://' : 'http://') + host
  const otherPort = new URL(origin)
  otherPort.port = otherPort.port === '1' ? '2' : '1'
  const page = origin + '/apply/path?view=full'
  const otherSite = 'https://other.invalid'
  return [
    ['no Origin or Referer', {}, 'csrf', 'csrf'],
    ['same-origin Referer only', { referer: page }, 'admitted', 'not-found'],
    ['foreign Referer only', { referer: otherSite + '/apply' }, 'csrf', 'csrf'],
    ['null Origin', { origin: 'null' }, 'csrf', 'csrf'],
    ['null Origin with same-origin Referer', { origin: 'null', referer: page }, 'csrf', 'csrf'],
    ['empty Origin with same-origin Referer', { origin: '', referer: page }, 'refused', 'not-found'],
    ['different Origin scheme', { origin: otherScheme }, 'refused', 'not-found'],
    ['different Referer scheme', { referer: otherScheme + '/apply' }, 'admitted', 'not-found'],
    ['different Origin port', { origin: otherPort.origin }, 'csrf', 'csrf'],
    ['foreign Origin', { origin: otherSite }, 'csrf', 'csrf'],
    ['foreign Origin with same-origin Referer', { origin: otherSite, referer: page }, 'csrf', 'csrf'],
    ['same Origin with foreign Referer', { origin, referer: otherSite + '/apply' }, 'admitted', 'not-found'],
    ['same Origin', { origin }, 'admitted', 'not-found'],
  ]
}

// The CSRF filter skips GET and HEAD. Session looks up the function before
// checking browser headers, and omits the problem body and content type on HEAD.
export function sessionFunctionReadOrigins(origin) {
  return [
    ['no Origin or Referer', { 'registry-client': 'page' }, 'admitted'],
    ['same Origin', { 'registry-client': 'page', origin }, 'admitted'],
    ['foreign Referer only', { 'registry-client': 'page', referer: 'https://other.invalid/page' }, 'admitted'],
    ['foreign Origin', { 'registry-client': 'page', origin: 'https://other.invalid' }, 'refused'],
    ['null Origin', { 'registry-client': 'page', origin: 'null' }, 'refused'],
    ['cross-site request', { 'registry-client': 'page', 'sec-fetch-site': 'cross-site' }, 'refused'],
    ['missing page header', {}, 'refused'],
  ]
}

// Session removes the incoming outcome header and relays a binding's own answer.
export const sessionFunctionOutcome = {
  header: 'registry-function-outcome',
  answers: {
    unmarked: { status: 409, value: null },
    unknown: { status: 409, value: 'unknown' },
    'not-written': { status: 502, value: 'not-written' },
  },
}

// The upstreams declare the reviewed browser methods, paths and parameter names.
// Session exports module IDs, prefixes and rewrites. Envoy forwards by prefix.
// The business modules come from deploy/examples/business-registration/session.yaml.
// The medical-renewal and permit-review modules are test layouts that mirror the
// development /registry/<projectId>/ and /api/functions/ mount convention.
// The function table and the product module inventory have separate routes.
export const deployments = {
  'business-registration': {
    selected: 'businesses',
    reference: true,
    functions: { 'register-business': { method: 'POST', module: 'businesses' } },
    upstreams: {
      businesses: { GET: ['/v1/records/businesses', '/v1/records/businesses/{recordId}'] },
    },
  },
  'medical-renewal': {
    selected: 'licences',
    functions: { renew: { method: 'POST', module: 'licences' } },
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
      { id: 'permit-flow', product: 'coordinator', prefix: '/registry/permit-flow/', rewrite: '/' },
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
      'permit-flow': {
        GET: ['/v1/workflows/permit-flow', '/v1/runs/{runId}'],
        POST: ['/v1/runs'],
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

// Session removes the incoming outcome header and relays a binding's own answer.
export const sessionFunctionOutcome = {
  header: 'registry-function-outcome',
  status: 409,
  value: 'unknown',
}

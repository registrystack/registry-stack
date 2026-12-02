// The upstreams declare the reviewed browser methods, paths and parameter names.
// Session exports module IDs, prefixes and rewrites. Envoy forwards by prefix.
// The business modules come from deploy/examples/business-registration/session.yaml.
// The medical-renewal and permit-review modules are test layouts that mirror the
// development /registry/<projectId>/ and /api/functions/ mount convention.
export const deployments = {
  'business-registration': {
    selected: 'businesses',
    reference: true,
    upstreams: {
      businesses: { GET: ['/v1/records/businesses', '/v1/records/businesses/{recordId}'] },
      functions: { POST: ['/functions/register-business'] },
    },
  },
  'medical-renewal': {
    selected: 'licences',
    modules: [
      { id: 'licences', product: 'breg', prefix: '/registry/licences/', rewrite: '/' },
      { id: 'functions', product: 'breg', prefix: '/api/functions/', rewrite: '/functions/' },
    ],
    upstreams: {
      licences: {
        GET: ['/v1/records/licences', '/v1/records/licences/{recordId}'],
        POST: ['/v1/actions/renew/target-conditions'],
      },
      functions: { POST: ['/functions/renew'] },
    },
  },
  'permit-review': {
    selected: 'permits',
    modules: [
      { id: 'permits', product: 'breg', prefix: '/registry/permits/', rewrite: '/' },
      { id: 'casework', product: 'casework', prefix: '/registry/casework/', rewrite: '/' },
      { id: 'permit-flow', product: 'coordinator', prefix: '/registry/permit-flow/', rewrite: '/' },
      { id: 'functions', product: 'breg', prefix: '/api/functions/', rewrite: '/functions/' },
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
      functions: { POST: ['/functions/assess-permit', '/functions/digest-application'] },
    },
  },
}

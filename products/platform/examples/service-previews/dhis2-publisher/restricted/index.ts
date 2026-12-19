import { defineFunction } from '../../generated/server.js'
import approval from './approval.json' with { type: 'json' }
import mapping from './mapping.json' with { type: 'json' }
import { publishExact } from './exact.ts'

export default defineFunction('publish-dhis2', (request, ctx) => publishExact(request, ctx, { fetch: globalThis.fetch, mapping, approval }))

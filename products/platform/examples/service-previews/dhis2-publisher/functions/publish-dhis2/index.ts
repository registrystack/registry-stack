import { defineFunction } from '../../generated/server.js'
import mapping from './mapping.json' with { type: 'json' }
import { publish } from './publish.ts'

export default defineFunction('publish-dhis2', (request, ctx) => publish(request, ctx, { fetch: globalThis.fetch, mapping }))

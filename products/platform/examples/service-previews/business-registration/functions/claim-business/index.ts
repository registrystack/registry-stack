import { defineFunction } from '../../generated/server.js'
import { claimBusiness } from './claim.js'

export default defineFunction('claim-business', (request, ctx) => claimBusiness(request, ctx))

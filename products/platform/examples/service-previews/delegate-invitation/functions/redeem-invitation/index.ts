import { defineFunction } from '../../generated/server.js'
import { redeemInvitation } from './redeem.js'

export default defineFunction('redeem-invitation', (request, ctx) => redeemInvitation(request, ctx))

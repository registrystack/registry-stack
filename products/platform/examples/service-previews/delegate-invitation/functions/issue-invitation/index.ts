import { defineFunction } from '../../generated/server.js'
import { issueInvitation } from './issue.js'

export default defineFunction('issue-invitation', (request, ctx) => issueInvitation(request, ctx))

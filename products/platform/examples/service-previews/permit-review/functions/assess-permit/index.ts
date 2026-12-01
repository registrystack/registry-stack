import { defineFunction } from '../../generated/server.js'
import { handleAssessment } from './assess.js'

// The Coordinator calls this function with its run host key, which the
// function host replaces with a placeholder. The function uses no registry
// client: it returns an assessment and records nothing itself.
export default defineFunction(async (request) => handleAssessment(request))

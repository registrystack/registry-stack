import { defineFunction } from '../../generated/server.js'
import { handleAssessment } from './assess.js'

// The Coordinator calls this function with the run host key, which the
// function host replaces with a placeholder. It holds no registry credential:
// it returns an assessment of the content the Coordinator read and records
// nothing itself.
export default defineFunction(async (request) => handleAssessment(request))

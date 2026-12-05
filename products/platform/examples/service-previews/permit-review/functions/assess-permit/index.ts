import { defineFunction } from '../../generated/server.js'
import { handleAssessment } from './assess.js'

// The function host authenticates the page gateway or Coordinator before invoking the binding.
// This function returns an assessment of the content the Coordinator read.
export default defineFunction('assess-permit', async (request) => handleAssessment(request))

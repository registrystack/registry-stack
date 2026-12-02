import { defineFunction } from '../../generated/server.js'
import { handleDigest } from './digest.js'

// The Coordinator calls this function with the run host key, which the
// function host replaces with a placeholder. It holds no registry credential:
// it hashes the content the Coordinator read and returns the digest.
export default defineFunction(async (request) => handleDigest(request))

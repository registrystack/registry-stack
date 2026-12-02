import { defineFunction } from '../../generated/server.js'
import { handleDigest } from './digest.js'

// This function hashes the content the Coordinator read and returns the digest.
// The function host validates the run host key before invoking the binding.
export default defineFunction(async (request) => handleDigest(request))

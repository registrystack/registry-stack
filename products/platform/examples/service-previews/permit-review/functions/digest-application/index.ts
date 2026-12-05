import { defineFunction } from '../../generated/server.js'
import { handleDigest } from './digest.js'

// This function hashes the content the Coordinator read and returns the digest.
// The function host authenticates the page gateway or Coordinator before invoking the binding.
export default defineFunction('digest-application', async (request) => handleDigest(request))

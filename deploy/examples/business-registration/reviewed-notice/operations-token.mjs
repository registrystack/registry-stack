// Print a short-lived token of the coordinator-operations client. The function
// `operate` of the README passes it to coordinatorctl. It runs in the machine
// clients' namespace, with that client's key at /run/intake/key.json.
import { token } from './intake.mjs'

try {
  process.stdout.write(await token('urn:example:coordinator', 'coordinator:operate', 'coordinator-operations'))
} catch (error) {
  const cause = error.cause?.code ? ' (' + error.cause.code + ')' : ''
  console.error('The issuer gave no token to coordinator-operations' + cause + '.')
  process.exitCode = 1
}

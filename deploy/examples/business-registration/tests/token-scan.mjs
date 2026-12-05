// Refuse a reference host run whose service logs or product audit files hold
// a token value: a JWT or a bearer credential. Each named product must have
// written at least one audit file.
//
//   token-scan.mjs SERVICE_LOG REFERENCE_CONFIG PRODUCT...
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { holdsToken } from './tokens.mjs'

const [logs, config, ...products] = process.argv.slice(2)
if (!logs || !config || !products.length) {
  console.error('Usage: token-scan.mjs SERVICE_LOG REFERENCE_CONFIG PRODUCT...')
  process.exit(2)
}
const files = [logs]
for (const product of products) {
  const directory = join(config, product, 'audit')
  const audits = readdirSync(directory).map(name => join(directory, name)).filter(path => statSync(path).isFile())
  if (!audits.length) throw new Error('No audit file in ' + directory.slice(config.length))
  files.push(...audits)
}
for (const file of files) {
  if (holdsToken(readFileSync(file, 'utf8'))) throw new Error('A token value appears in ' + file.slice(config.length))
}

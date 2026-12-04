// Refuse a reference host run whose service logs or product audit files hold
// a token value: a JWT or a bearer credential.
//
//   token-scan.mjs SERVICE_LOG REFERENCE_CONFIG PRODUCT...
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'

const [logs, config, ...products] = process.argv.slice(2)
if (!logs || !config || !products.length) {
  console.error('Usage: token-scan.mjs SERVICE_LOG REFERENCE_CONFIG PRODUCT...')
  process.exit(2)
}
const files = [logs]
for (const product of products) {
  const directory = join(config, product, 'audit')
  for (const name of readdirSync(directory)) {
    if (statSync(join(directory, name)).isFile()) files.push(join(directory, name))
  }
}
const jwt = /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/
const bearer = /Bearer\s+[A-Za-z0-9._~+\/-]{16,}/
for (const file of files) {
  const text = readFileSync(file, 'utf8')
  if (jwt.test(text) || bearer.test(text)) throw new Error('A token value appears in ' + file.slice(config.length))
}
if (files.length < products.length + 1) throw new Error('Expected service logs and audit files from every product.')

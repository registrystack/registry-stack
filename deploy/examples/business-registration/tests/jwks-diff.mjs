// Compare two JWKS documents and describe how they differ by key ID and field
// name only. No key material reaches the output. Key order is not compared:
// ThunderID does not publish its keys in a stable order.
//
//   jwks-diff.mjs BEFORE.json AFTER.json   exits 1 and prints each difference
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

export function jwksDifferences(before, after) {
  const byKid = document => new Map(document.keys.map(key => [key.kid, key]))
  const old = byKid(before)
  const restored = byKid(after)
  const differences = []
  for (const kid of old.keys()) {
    if (!restored.has(kid)) differences.push(`key ${kid} missing after restore`)
  }
  for (const kid of restored.keys()) {
    if (!old.has(kid)) differences.push(`key ${kid} added after restore`)
  }
  for (const [kid, key] of old) {
    const other = restored.get(kid)
    if (!other) continue
    const fields = [...new Set([...Object.keys(key), ...Object.keys(other)])]
      .filter(field => JSON.stringify(key[field]) !== JSON.stringify(other[field])).sort()
    if (fields.length) differences.push(`key ${kid} changed fields: ${fields.join(',')}`)
  }
  return differences
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [beforePath, afterPath] = process.argv.slice(2)
  const read = path => JSON.parse(readFileSync(path, 'utf8'))
  const differences = jwksDifferences(read(beforePath), read(afterPath))
  for (const line of differences) process.stderr.write(line + '\n')
  process.exitCode = differences.length ? 1 : 0
}

// Write a BReg runtime file of this recipe that says where TLS ends. BReg
// requires `listener.tlsTermination` from v0.63.0 on, and v0.62.0 refuses it.
// The file of an instance that was installed with v0.62.0 or earlier lacks it.
// The products of this recipe share a loopback address behind the gateway, so
// the value is `loopback-plaintext`. A file that has the member keeps its
// value. SOURCE and TARGET can be the same file. It prints nothing.
//
//   state-tls-termination.mjs YAML_MODULE SOURCE TARGET
import { chmodSync, readFileSync, writeFileSync } from 'node:fs'
import { isAbsolute } from 'node:path'
import { pathToFileURL } from 'node:url'

const paths = process.argv.slice(2)
if (paths.length !== 3 || !paths.every(isAbsolute)) {
  console.error('Usage: state-tls-termination.mjs YAML_MODULE SOURCE TARGET (absolute paths)')
  process.exit(2)
}
const [yaml, source, target] = paths
const { parse, stringify } = await import(pathToFileURL(yaml))
const runtime = parse(readFileSync(source, 'utf8'))
runtime.listener.tlsTermination ??= 'loopback-plaintext'
writeFileSync(target, stringify(runtime, { aliasDuplicateObjects: false }), { mode: 0o600 })
chmodSync(target, 0o600)

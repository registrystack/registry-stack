// Write the serving ThunderID deployment file: the supplied base (server, jwt,
// crypto and database blocks) plus the store settings `rstack identity
// generate thunderid` wrote. The generated server settings join the base ones.
// It refuses to overwrite an existing file and prints nothing.
//
//   merge-thunderid-deployment.mjs YAML_MODULE BASE GENERATED OUTPUT
import { readFile, writeFile } from 'node:fs/promises'
import { pathToFileURL } from 'node:url'

const [yamlModule, basePath, generatedPath, output] = process.argv.slice(2)
if (!output) throw new Error('Pass the yaml module, the base file, the generated file and a new output path.')
const { parse, stringify } = await import(pathToFileURL(yamlModule))
const base = parse(await readFile(basePath, 'utf8'))
const generated = parse(await readFile(generatedPath, 'utf8'))
const merged = { ...base, ...generated, server: { ...base.server, ...generated.server } }
await writeFile(output, stringify(merged), { flag: 'wx', mode: 0o600 })

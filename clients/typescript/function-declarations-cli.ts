// One-shot host transport for the checked preview inputs. No project path,
// handler, plugin or project-selected compiler crosses this boundary.
import { generateFunctionDeclarations, type FunctionGeneration } from './generate-function-declarations.ts'

async function generate() {
  if (process.argv.length !== 2) throw new Error()
  const chunks: Buffer[] = []
  let size = 0
  for await (const chunk of process.stdin) {
    size += chunk.length
    if (size > 16 * 1024 * 1024) throw new Error()
    chunks.push(chunk)
  }
  const request: FunctionGeneration & { version: number } =
    JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)))
  if (request.version !== 1 || Object.keys(request)
    .some(key => !['version', 'basis', 'registers', 'functions', 'products'].includes(key))) throw new Error()
  const json = JSON.stringify(generateFunctionDeclarations(request))
  if (Buffer.byteLength(json) > 8 * 1024 * 1024) throw new Error()
  return json
}

try {
  process.stdout.write(await generate() + '\n')
} catch {
  process.stdout.write('{"error":"invalid-input"}\n')
  process.exitCode = 1
}

// Optional one-shot Node adapter for a trusted host's admitted capture.
// It never accepts a project path or executable and never forwards diagnostics.
import { createFunctionLanguageService, type FunctionInputs } from './function-authoring.ts'
import { functionLibraries } from './generate-function-declarations.ts'
import { packageVersion } from './generator-package.ts'

type Query = Omit<FunctionInputs, 'libraries'> & { version: 1 } & (
  | { path: string; offset: number }
  | { position: { file: string; version: 0; line: number; character: number } }
)

// Match the native saved-file cursor. Preserve the BOM and CRLF offsets,
// without allowing the column to spill into the next line.
function cursor(input: Query) {
  const path = 'position' in input ? input.position.file : input.path
  if (typeof path !== 'string' || !Object.hasOwn(input.files, path)) throw new Error()
  const text = input.files[path]!
  let offset: number
  if ('position' in input) {
    const { line, character, version } = input.position
    if ('path' in input || 'offset' in input || version !== 0 ||
        Object.keys(input.position).some(key => !['file', 'version', 'line', 'character'].includes(key)) ||
        !Number.isSafeInteger(line) || line < 0 || !Number.isSafeInteger(character) || character < 0) throw new Error()
    let start = 0
    for (let i = 0; i < line; i++) {
      start = text.indexOf('\n', start) + 1
      if (!start) throw new Error()
    }
    const newline = text.indexOf('\n', start)
    const end = newline === -1 ? text.length : newline
    offset = start + character
    if (offset > end || (offset === end && text[end - 1] === '\r')) throw new Error()
  } else {
    offset = input.offset
  }
  if (!Number.isSafeInteger(offset) || offset < 0 || offset > text.length ||
      (text[offset - 1] === '\r' && text[offset] === '\n') ||
      (text.charCodeAt(offset - 1) >= 0xd800 && text.charCodeAt(offset - 1) <= 0xdbff &&
        text.charCodeAt(offset) >= 0xdc00 && text.charCodeAt(offset) <= 0xdfff)) throw new Error()
  return { path, offset }
}

async function run() {
  const chunks: Buffer[] = []
  let size = 0
  for await (const chunk of process.stdin) {
    size += chunk.length
    if (size > 16 * 1024 * 1024) throw new Error()
    chunks.push(chunk)
  }
  const input: Query = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)))
  if (input.version !== 1 || Object.keys(input).some(k => !['version', 'path', 'offset', 'position', 'files', 'declarations', 'expected'].includes(k))
    || process.argv.length !== 2 || input.expected && input.expected.generatorVersion !== packageVersion) {
    throw new Error()
  }
  const { path, offset } = cursor(input)
  const view = await createFunctionLanguageService({ ...input, libraries: functionLibraries() })
  try {
    return view.resolve(path, offset)
  } finally {
    view.service.dispose()
  }
}

try {
  process.stdout.write(JSON.stringify(await run()) + '\n')
} catch {
  process.stdout.write('{"coverage":"unavailable","reason":"invalid-request"}\n')
  process.exitCode = 1
}

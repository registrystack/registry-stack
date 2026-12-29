// Shared by an editor worker and the local provider. The host supplies the whole
// inventory. Module resolution must never consult a project, plugin or ts.sys.
import ts from 'typescript'

export interface FunctionBasis {
  service: string
  serviceDigest: string
  dependencies: Record<string, string>
  generatorVersion: string
}

export interface FunctionRegister {
  member: string
  instance: string
  project: string
  openapiDigest: string
  file: string
  clientStart: number
  actions: { key: string; methodStart: number; argument: number }[]
}

export interface FunctionDeclarations {
  version: 1
  typescriptVersion: string
  basis: FunctionBasis
  imports: { functions: string; server: string }
  files: Record<string, string>
  registers: FunctionRegister[]
  digest: string
}

export interface FunctionTarget {
  service: string
  project: string
  product: 'breg'
  instance: string
  module: null
  container: null
  kind: 'register' | 'action'
  key: string
}

export interface FunctionResolution {
  coverage: 'complete' | 'partial' | 'stale' | 'unavailable'
  reason?: 'missing-declarations' | 'stale-declarations' | 'unresolved' | 'computed'
  range?: ts.TextSpan
  target?: FunctionTarget
}

export interface FunctionInputs {
  files: Record<string, string>
  libraries: Record<string, string>
  /** Only accept declarations from the selected generator, never the project or a query client. */
  declarations?: FunctionDeclarations
  /** The host independently hashes the current authorized service and dependencies. */
  expected?: FunctionBasis
}

export function relativeFile(path: string): boolean {
  return path.length > 0 && path.length <= 1024 && !/[\\:\0-\x1f]/u.test(path)
    && path.split('/').every(part => part !== '' && part !== '.' && part !== '..' && part !== 'node_modules')
}

const sha256 = /^[0-9a-f]{64}$/u

/** @internal */
export function validBasis(basis: FunctionBasis): boolean {
  return relativeFile(basis.service) && /(?:^|\/)service\.yaml$/u.test(basis.service)
    && sha256.test(basis.serviceDigest) && Object.entries(basis.dependencies)
      .every(([path, digest]) => relativeFile(path) && sha256.test(digest))
}

function sameBasis(actual: FunctionBasis, expected: FunctionBasis): boolean {
  return actual.service === expected.service && actual.generatorVersion === expected.generatorVersion
    && actual.serviceDigest === expected.serviceDigest
    && Object.keys(actual.dependencies).length === Object.keys(expected.dependencies).length
    && Object.entries(expected.dependencies).every(([path, digest]) => actual.dependencies[path] === digest)
}

function validMap(data: FunctionDeclarations): boolean {
  const { registers, imports, basis, files } = data
  const root = basis.service.slice(0, -'service.yaml'.length) + 'generated/'
  return validBasis(basis) && imports.functions === '@registrystack/client/functions' && imports.server === '../../generated/server.js'
    && Object.hasOwn(files, root + 'server.d.ts')
    && new Set(registers.map(register => register.member)).size === registers.length
    && new Set(registers.map(register => register.instance)).size === registers.length
    && registers.every(register => {
      const { project, instance, member, file, clientStart, openapiDigest } = register
      return Object.hasOwn(basis.dependencies, project) && /(?:^|\/)registry\.yaml$/u.test(project)
        && /^[a-z][a-z0-9_-]{0,63}$/u.test(instance) && /^[a-zA-Z][a-zA-Z0-9_]*$/u.test(member)
        && file === root + 'service.' + member + '.d.ts' && Object.hasOwn(files, file)
        && Number.isSafeInteger(clientStart) && clientStart >= 0 && sha256.test(openapiDigest)
        && register.actions.every(({ key, methodStart, argument }) => typeof key === 'string'
          && key.length > 0 && key.length <= 128 && Number.isSafeInteger(methodStart) && methodStart > clientStart
          && Number.isSafeInteger(argument) && argument >= 0)
    })
}

// The digest covers the declaration bytes AND the recorded declaration positions.
// This detects replacement, not authorship. The trusted host still owns the pin.
async function declarationDigest(data: Omit<FunctionDeclarations, 'digest'>): Promise<string> {
  const bytes = new TextEncoder().encode(JSON.stringify(data))
  const hash = await crypto.subtle.digest('SHA-256', bytes)
  return Array.from(new Uint8Array(hash), n => n.toString(16).padStart(2, '0')).join('')
}

const client = '@registrystack/client/'
const libraryName = /^lib(?:\.[a-z0-9.]+)?\.d\.ts$/u

// Keep resolution inside the admitted files. In particular, an escaping "../"
// cannot be normalized to a plausible file at the root of the virtual project.
function importedFile(specifier: string, from: string, files: Map<string, string>): string | undefined {
  let path: string
  if (specifier.startsWith(client)) {
    const key = specifier.slice(client.length)
    if (['functions', 'tasks'].includes(key)) path = client + key + '/index'
    else if (['schema', 'core'].includes(key)) path = client + key
    else if (/^products\/[a-z0-9-]+$/u.test(key)) path = client + key.replace('products/', 'generated/')
    else return
  } else {
    if (!specifier.startsWith('./') && !specifier.startsWith('../')) return
    const segments = from.split('/').slice(0, -1)
    for (const part of specifier.split('/')) {
      if (part === '..') {
        if (!segments.pop()) return
      } else if (part !== '.') segments.push(part)
    }
    path = segments.join('/')
    if (path.startsWith(client) && !from.startsWith(client)) return
  }
  const base = path.replace(/\.[jt]s$/u, '')
  return [base + '.ts', base + '.d.ts', base + '.js'].find(file => files.has(file))
}

/** @internal Also used by the generator for declaration-only emit. */
export function virtualService(sources: Record<string, string>, libraries: Record<string, string>, emit = false) {
  const files = new Map(Object.entries(sources))
  const versions = new Map<string, number>()
  for (const [name, text] of Object.entries(libraries)) {
    if (!libraryName.test(name)) throw new Error('Invalid compiler library.')
    files.set(name, text)
  }
  const relative = (file: string) => file.replace(/^\//u, '')
  const read = (file: string) => files.get(relative(file))
  const service = ts.createLanguageService({
    getCompilationSettings: () => ({
      target: ts.ScriptTarget.ES2023, module: ts.ModuleKind.ESNext, moduleResolution: ts.ModuleResolutionKind.Bundler,
      strict: true, allowJs: true, checkJs: true, allowImportingTsExtensions: true, skipLibCheck: true,
      noEmit: !emit, declaration: emit, emitDeclarationOnly: emit, types: [],
      lib: ['lib.es2023.d.ts', 'lib.dom.d.ts', 'lib.dom.iterable.d.ts'],
    }),
    getScriptFileNames: () => Object.keys(sources),
    getScriptVersion: file => String(versions.get(relative(file)) ?? 0),
    getScriptSnapshot(file) {
      const text = read(file)
      return text === undefined ? undefined : ts.ScriptSnapshot.fromString(text)
    },
    getCurrentDirectory: () => '/',
    getDefaultLibFileName: () => '/lib.es2023.d.ts',
    fileExists: file => files.has(relative(file)),
    readFile: read,
    readDirectory: () => [],
    useCaseSensitiveFileNames: () => true,
    resolveModuleNames: (names, from) => names.map(name => {
      const resolvedFileName = importedFile(name, relative(from), files)
      return resolvedFileName ? { resolvedFileName } : undefined
    }),
  })
  return {
    service,
    replace(path: string, text: string) {
      files.set(path, text)
      versions.set(path, (versions.get(path) ?? 0) + 1)
    },
  }
}

function nodeAt(source: ts.SourceFile, position: number): ts.Node {
  let found: ts.Node = source
  for (;;) {
    const child: ts.Node | undefined = found.forEachChild(node =>
      node.getStart(source) <= position && position < node.end ? node : undefined)
    if (!child) return found
    found = child
  }
}

function resolveNative(program: ts.Program, source: ts.SourceFile, position: number,
    declarations: FunctionDeclarations, suggestions?: FunctionTarget[]): FunctionResolution {
  const node = nodeAt(source, position)
  const checker = program.getTypeChecker()
  const empty: FunctionResolution = { coverage: 'complete' }
  const partial: FunctionResolution = { coverage: 'partial', reason: 'unresolved' }
  const clients = (type: ts.Type) => declarations.registers.filter(entry =>
    (type.isIntersection() ? type.types : [type]).some(part =>
      part.getSymbol()?.declarations?.some(decl => ts.isClassDeclaration(decl)
        && decl.getSourceFile().fileName === entry.file && decl.getStart() === entry.clientStart)))
  const link = (register: FunctionRegister, action?: string): FunctionResolution => {
    const { project, instance } = register
    const quotes = ts.isStringLiteralLike(node) ? 1 : 0
    return {
      coverage: 'complete',
      range: { start: node.getStart(source) + quotes, length: node.getWidth(source) - quotes * 2 },
      target: {
        service: declarations.basis.service, product: 'breg', instance, project, module: null, container: null,
        kind: action ? 'action' : 'register', key: action ?? instance,
      },
    }
  }

  // A Function handler is itself an argument to defineFunction. Its body
  // belongs to a new scope, even for tokens outside a nested call.
  const outer = ts.findAncestor(node.parent, part => ts.isFunctionLike(part) ? 'quit' : ts.isCallExpression(part))
  const call = outer && ts.isCallExpression(outer) ? outer : undefined
  const argument = call?.arguments.findIndex(arg => arg.getStart(source) <= position && position < arg.end) ?? -1
  if (call && argument >= 0) {
    const signature = checker.getResolvedSignature(call)?.declaration
    if (!signature) return partial
    const register = declarations.registers.find(entry => entry.file === signature.getSourceFile().fileName)
    if (!register) return empty
    const action = register.actions.find(item => item.methodStart === signature.getStart() && item.argument === argument)
    if (!action) return empty
    // TypeScript can select one declaration for two compatible overloads
    // on a union. That does not identify which register owns this use.
    if (checker.getTypeAtLocation(call.expression).isUnionOrIntersection()) return partial
    if (ts.isPropertyAccessExpression(call.expression) || ts.isElementAccessExpression(call.expression)) {
      const receivers = clients(checker.getTypeAtLocation(call.expression.expression))
      if (receivers.length !== 1 || receivers[0] !== register) return partial
    }
    if (call.arguments[argument] !== node || !ts.isStringLiteralLike(node)
        || (ts.isElementAccessExpression(call.expression) && !ts.isStringLiteralLike(call.expression.argumentExpression))) {
      return { coverage: 'partial', reason: 'computed' }
    }
    if (suggestions && node.text === '' && node.getWidth(source) === 2 && position === node.getStart(source) + 1) {
      // A failed overload match can select any one declaration. Offer only
      // overloads from this exact generated client, at this argument position.
      const starts = new Set(checker.getTypeAtLocation(call.expression).getCallSignatures()
        .map(item => item.getDeclaration()).filter(decl => decl?.getSourceFile().fileName === register.file)
        .map(decl => decl.getStart()))
      for (const candidate of register.actions) {
        if (candidate.argument === argument && starts.has(candidate.methodStart)) {
          suggestions.push(link(register, candidate.key).target!)
        }
      }
    }
    return node.text === action.key ? link(register, action.key) : partial
  }

  // An inferred client can be an intersection with the server's metadata and
  // Proposal helpers. Its class declaration survives renaming and destructuring.
  if (!ts.isIdentifier(node)) return empty
  const value = ts.isBindingElement(node.parent) && node.parent.propertyName === node ? node.parent.name : node
  const type = checker.getTypeAtLocation(value)
  if (type.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown) || type.isUnion()) return partial
  const matches = clients(type)
  return matches.length === 1 ? link(matches[0]!) : matches.length ? partial : empty
}

/** Reuse the service for script text edits only. Dispose it on a scope, binding or dependency change. */
export async function createFunctionLanguageService({ files, libraries, declarations, expected }: FunctionInputs) {
  // Capture strings before the asynchronous digest check. The caller can already
  // be editing another revision by the time it completes.
  files = { ...files }
  libraries = { ...libraries }
  const sources = Object.entries(files)
  let total = sources.reduce((sum, [, text]) => sum + (typeof text === 'string' ? text.length : 0), 0)
  if (sources.length > 128 || sources.some(([file, text]) => !relativeFile(file) || file.startsWith(client)
      || !/\.[jt]s$/u.test(file) || file.endsWith('.d.ts') || typeof text !== 'string' || text.length > 2 ** 20)
    || total > 8 * 2 ** 20) {
    throw new Error('Invalid Function inventory.')
  }
  let verified: FunctionDeclarations | undefined
  if (declarations && expected && declarations.version === 1 && declarations.typescriptVersion === ts.version
      && sameBasis(declarations.basis, expected) && validMap(declarations)) {
    const { digest, ...data } = structuredClone(declarations)
    if (Object.keys(data.files).every(file => relativeFile(file) && file.endsWith('.d.ts')
      && !Object.hasOwn(files, file.replace(/\.d\.ts$/u, '.ts')) && !Object.hasOwn(files, file.replace(/\.d\.ts$/u, '.js')))
      && digest === await declarationDigest(data)) verified = { ...data, digest }
  }
  const { service, replace } = virtualService({ ...files, ...verified?.files }, libraries)
  function update(path: string, text: string) {
    if (!Object.hasOwn(files, path) || typeof text !== 'string' || text.length > 2 ** 20
        || total - files[path]!.length + text.length > 8 * 2 ** 20) {
      throw new Error('Invalid Function edit.')
    }
    total += text.length - files[path]!.length
    files[path] = text
    replace(path, text)
  }
  function lookup(path: string, offset: number, suggestions?: FunctionTarget[]): FunctionResolution {
    if (!Object.hasOwn(files, path) || !Number.isSafeInteger(offset) || offset < 0 || offset > files[path]!.length) {
      throw new Error('Invalid Function position.')
    }
    if (!verified) return declarations
      ? { coverage: 'stale', reason: 'stale-declarations' }
      : { coverage: 'unavailable', reason: 'missing-declarations' }
    const program = service.getProgram()!
    return resolveNative(program, program.getSourceFile(path)!, offset, verified, suggestions)
  }
  return {
    service, update,
    resolve: (path: string, offset: number) => lookup(path, offset),
    actionsAt(path: string, offset: number) {
      const targets: FunctionTarget[] = []
      lookup(path, offset, targets)
      return targets
    },
  }
}

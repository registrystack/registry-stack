// Node-only build step. Accept the same product bindings and generated OpenAPI
// as a checked preview. Never load, run or write an application's code.
import { createHash } from 'node:crypto'
import { readFileSync, readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import { validBasis, virtualService, type FunctionBasis, type FunctionDeclarations, type FunctionRegister } from './function-authoring.ts'
import { generate } from './generate.ts'
import {
  checkRegisterMember, generatePreviewFunctionBinding, generateService, hasProposalOperations,
  type PreviewBindingSettings, type RegisterDescription,
} from './generate-service.ts'
import { packageFile, packageName, packageVersion } from './generator-package.ts'

export interface FunctionGeneration extends Omit<PreviewBindingSettings, 'registers'> {
  basis: FunctionBasis
  /** Keyed by the authored reference. Supply the member chosen by the preview plan. */
  registers: Record<string, { member: string; project: string; openapi: string; authorProfiles?: readonly string[] }>
}

const hash = (source: string) => createHash('sha256').update(source).digest('hex')

/** Trusted libraries for this tool's compiler, never the application's TypeScript. */
export function functionLibraries(): Record<string, string> {
  const root = dirname(fileURLToPath(import.meta.resolve('typescript')))
  const files = readdirSync(root).filter(name => /^lib(?:\.[a-z0-9.]+)?\.d\.ts$/u.test(name))
  return Object.fromEntries(files.map(name => [name, readFileSync(join(root, name), 'utf8')]))
}

function packageTypes(products: readonly string[]): Record<string, string> {
  const root = dirname(fileURLToPath(packageFile))
  const modules = new Set([
    'functions/index', 'functions/key', 'functions/store', 'core', 'schema', 'version',
    'tasks/index', 'tasks/registry', 'tasks/proposals', 'tasks/files', 'tasks/shared', 'tasks/casework',
    'generated/documents', 'generated/casework', ...products.map(product => 'generated/' + product),
  ])
  return Object.fromEntries([...modules].map(name => {
    const file = name + '.d.ts'
    return [packageName + '/' + file, readFileSync(join(root, 'dist', file), 'utf8')]
  }))
}

interface Literal {
  key: string
  method: string
  argument: number
}

// Index the emitted overload declarations, so the checker can match declaration
// identity even for an aliased import, a renamed destructure or a typed helper.
function positions(file: string, source: string, literals: Literal[]) {
  const tree = ts.createSourceFile(file, source, ts.ScriptTarget.ES2023)
  const client = tree.statements.find((node): node is ts.ClassDeclaration =>
    ts.isClassDeclaration(node) && node.name?.text === 'Client')
  if (!client) throw new Error('Missing generated register client.')
  const actions = literals.map(({ key, method, argument }) => {
    const matches = client.members.filter(node => {
      if (!ts.isMethodDeclaration(node) || node.name.getText(tree) !== method) return false
      const type = node.parameters[argument]?.type
      return type && ts.isLiteralTypeNode(type) && ts.isStringLiteral(type.literal) && type.literal.text === key
    })
    if (matches.length !== 1) throw new Error('Expected one generated Action overload.')
    return { key, methodStart: matches[0]!.getStart(tree), argument }
  })
  return { clientStart: client.getStart(tree), actions }
}

export function generateFunctionDeclarations(input: FunctionGeneration): FunctionDeclarations {
  const { basis, registers, functions, products = [] } = input
  if (basis.generatorVersion !== packageVersion || !validBasis(basis) ||
      !Array.isArray(products) || products.some(product => typeof product !== 'string' || !/^[a-z][a-z0-9-]*$/u.test(product))) {
    throw new Error('Invalid Function declaration basis.')
  }
  const directory = basis.service.slice(0, -'service.yaml'.length) + 'generated/'
  const sources: Record<string, string> = {}
  const routed: Record<string, { member: string; kind: 'breg' }> = Object.create(null)
  const descriptions: Record<string, RegisterDescription> = Object.create(null)
  const settings: Record<string, { sourceText: string; import: string }> = Object.create(null)
  const entries = Object.entries(registers).map(([instance, { member, project, openapi, authorProfiles }], index) => {
    checkRegisterMember(member)
    if (!/^[a-z][a-z0-9_-]{0,63}$/u.test(instance) || !Object.hasOwn(basis.dependencies, project)
      || !/(?:^|\/)registry\.yaml$/u.test(project) || Object.hasOwn(descriptions, member)) {
      throw new Error('Invalid Function register.')
    }
    const literals: Literal[] = []
    const sourceText = generate(openapi, { breg: true, product: member,
      onAction: (key, method, argument) => literals.push({ key, method, argument }) })
    const stem = 'service.' + member
    sources[directory + stem + '.ts'] = sourceText
    settings[member] = { sourceText, import: './' + stem + '.js' }
    descriptions[member] = { register: 'breg-project-' + index, authorProfiles: hasProposalOperations(sourceText) ? authorProfiles : [] }
    routed[instance] = { kind: 'breg', member }
    return { instance, member, project, openapiDigest: hash(openapi), file: directory + stem + '.d.ts', literals }
  })
  sources[directory + 'server.ts'] = generateService({ registers: descriptions, products }, {
    entry: 'preview-server', registers: settings,
  }) + '\n' + generatePreviewFunctionBinding({ registers: routed, functions, products })

  const files = packageTypes(products)
  const { service } = virtualService({ ...files, ...sources }, functionLibraries(), true)
  try {
    for (const path of Object.keys(sources)) {
      const emitted = service.getEmitOutput(path, true)
      const declaration = emitted.outputFiles[0]
      if (emitted.emitSkipped || emitted.outputFiles.length !== 1 || !declaration?.name.endsWith('.d.ts')
        || service.getSyntacticDiagnostics(path).length || service.getSemanticDiagnostics(path).length) {
        throw new Error('Cannot generate matching Function declarations.')
      }
      files[path.slice(0, -3) + '.d.ts'] = declaration.text
    }
  } finally {
    service.dispose()
  }
  const map: FunctionRegister[] = entries.map(({ literals, ...entry }) => ({
    ...entry, ...positions(entry.file, files[entry.file]!, literals),
  }))
  const data = {
    version: 1 as const, typescriptVersion: ts.version, basis: structuredClone(basis),
    imports: { functions: packageName + '/functions', server: '../../generated/server.js' },
    files, registers: map,
  }
  return { ...data, digest: hash(JSON.stringify(data)) }
}

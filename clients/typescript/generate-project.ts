#!/usr/bin/env node
import { spawnSync } from 'node:child_process'
import { closeSync, constants as fsConstants, fstatSync, lstatSync, mkdirSync, mkdtempSync, openSync, readFileSync, readSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { validRegisterRoutePrefix } from './core.ts'
import { generate } from './generate.ts'
import {
  checkRegisterMember, generatePreviewFunctionBinding, generatePreviewRoutes, generateService, hasProposalOperations,
  type PreviewFunction, type RegisterDescription, type ServiceSettings,
} from './generate-service.ts'
import { compatibleClientVersions } from './version.ts'
import { checkInstalledClient, packageFile, packageVersion } from './generator-package.ts'
import { MAXIMUM_MANIFEST_BYTES, parseYamlManifestHeader, type YamlManifestHeader } from './manifest-yaml.ts'

const packageRoot = dirname(realpathSync(fileURLToPath(packageFile)))
const usage = 'Usage: registry-generate --register member=/path/to/project [--register member=/other/project] '
  + '[--products documents,casework] [--casework-project member --casework-project member ...] [--author-profile member=profile] [--route-prefix member=/prefix] [--preview [--preview-function id[=product:kind,...]] [--preview-machine-function id] [--preview-public-function id] [--preview-service-function id=product:kind,...] ...] --output service.ts'
  + '\n   or: registry-generate --preview --products casework [--preview-function id[=casework:casework] ...] --output service.ts'

function assignment(value: string): [string, string] {
  const equal = value.indexOf('=')
  if (equal < 1 || equal === value.length - 1) throw new Error('Expected member=value. ' + usage)
  return [value.slice(0, equal), value.slice(equal + 1)]
}

function physicalPath(path: string): string {
  if (lstatSync(path, { throwIfNoEntry: false })) return realpathSync(path)
  return join(physicalPath(dirname(path)), basename(path))
}

function outsidePackage(path: string): void {
  const inside = (target: string) => {
    const fromPackage = relative(packageRoot, target)
    return !isAbsolute(fromPackage) && fromPackage !== '..' && !fromPackage.startsWith('..' + sep)
  }
  if (inside(path) || inside(physicalPath(path))) throw new Error('The output is inside the package: ' + path)
}

const ADAPTER_PROJECT_API_VERSION = 'id.registrystack.org/formats/adapter/project/v1alpha1'
const ADAPTER_PROJECT_KIND = 'AdapterProject'
const utf8Decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })

type ProjectSource =
  | { kind: 'breg' }
  | { kind: 'adapter'; compiledOpenApi?: string }

function entryPresent(path: string): boolean {
  try {
    lstatSync(path)
    return true
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return false
    throw error
  }
}

function precompiledOpenApiPresent(path: string): boolean {
  let stat
  try {
    stat = statSync(path)
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return false
    throw error
  }
  if (!stat.isFile()) {
    throw new Error('Precompiled OpenAPI contract ' + path + ' must be a regular file.')
  }
  return true
}

function readBoundedRegularFileUtf8(path: string, maxBytes: number): string {
  const flags = fsConstants.O_RDONLY
    | (fsConstants.O_NONBLOCK ?? 0)
    | (fsConstants.O_NOCTTY ?? 0)
  const fd = openSync(path, flags)
  try {
    const stat = fstatSync(fd)
    if (!stat.isFile()) {
      throw new Error('Manifest ' + path + ' must be a regular file.')
    }
    if (stat.size > maxBytes) {
      throw new Error('Manifest ' + path + ' exceeds the ' + maxBytes + '-byte (1 MiB) document limit.')
    }
    const chunks: Buffer[] = []
    let total = 0
    const chunkSize = 64 * 1024
    while (true) {
      const remaining = maxBytes + 1 - total
      const buf = Buffer.allocUnsafe(Math.min(chunkSize, remaining))
      const bytesRead = readSync(fd, buf, 0, buf.length, null)
      if (bytesRead === 0) break
      total += bytesRead
      if (total > maxBytes) {
        throw new Error('Manifest ' + path + ' exceeds the ' + maxBytes + '-byte (1 MiB) document limit.')
      }
      chunks.push(bytesRead === buf.length ? buf : buf.subarray(0, bytesRead))
    }
    const bytes = chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks, total)
    try {
      return utf8Decoder.decode(bytes)
    } catch {
      throw new Error('Manifest ' + path + ' is not valid UTF-8.')
    }
  } finally {
    closeSync(fd)
  }
}

/**
 * Selection rule for `--register member=/path/to/project`:
 * - A directory with both `registry.yaml` and `project.yaml` is refused as ambiguous.
 * - A directory with `project.yaml` selects Adapter after verifying `AdapterProject` headers.
 *   It reads `generated/openapi.json` beside `project.yaml` when present, otherwise compiles with
 *   `adapterctl` when `pack.yaml` sits beside `project.yaml`, and refuses otherwise.
 * - Any other directory selects BReg and compiles with `bregctl`.
 */
function selectProjectSource(member: string, project: string): ProjectSource {
  const hasRegistry = entryPresent(join(project, 'registry.yaml'))
  const projectManifest = join(project, 'project.yaml')
  const hasProject = entryPresent(projectManifest)
  if (hasRegistry && hasProject) {
    throw new Error('Project directory for ' + member + ' contains both registry.yaml and project.yaml: ' + project)
  }
  if (!hasProject) return { kind: 'breg' }
  const source = readBoundedRegularFileUtf8(projectManifest, MAXIMUM_MANIFEST_BYTES)
  let manifest: YamlManifestHeader
  try {
    manifest = parseYamlManifestHeader(source)
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error)
    throw new Error('Invalid project.yaml for ' + member + ' (' + projectManifest + '): ' + reason + '. Expected AdapterProject.')
  }
  if (manifest.apiVersion !== ADAPTER_PROJECT_API_VERSION || manifest.kind !== ADAPTER_PROJECT_KIND) {
    throw new Error('Unsupported project.yaml for ' + member + ': expected AdapterProject (' + projectManifest + ').')
  }
  const compiled = join(project, 'generated', 'openapi.json')
  if (precompiledOpenApiPresent(compiled)) return { kind: 'adapter', compiledOpenApi: compiled }
  if (entryPresent(join(project, 'pack.yaml'))) return { kind: 'adapter' }
  throw new Error('Adapter project ' + member + ' has no generated/openapi.json and no pack.yaml beside project.yaml. Run adapterctl compile first.')
}

function missingCompiler(tool: 'bregctl' | 'adapterctl', error: NodeJS.ErrnoException | undefined): Error | undefined {
  const selected = process.env.RSTACK_GENERATION_DIR
  if (error?.code !== 'ENOENT' && !(selected && error?.code === 'ENOTDIR')) return
  const product = tool === 'bregctl' ? 'breg' : 'adapter'
  if (selected) {
    return new Error('rstack.client.' + tool + '-missing: cannot find ' + tool
      + ' in the selected release. Run rstack install ' + product + '.')
  }
  const variable = tool === 'bregctl' ? 'RSTACK_BREGCTL_BIN' : 'RSTACK_ADAPTERCTL_BIN'
  return new Error('Cannot find ' + tool + ' on PATH or at ' + variable + '.')
}

function checkCompilerVersion(tool: 'bregctl' | 'adapterctl', compiler: string): void {
  const result = spawnSync(compiler, ['--version'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] })
  const missing = missingCompiler(tool, result.error)
  if (missing) throw missing
  if (result.error || result.status !== 0) throw new Error('Cannot read the ' + tool + ' version. Run ' + tool + ' --version.')
  const reported = new RegExp('^' + tool + ' (\\S+)$', 'u').exec(result.stdout.trim())?.[1]
  if (!reported) throw new Error('Cannot read the ' + tool + ' version. Run ' + tool + ' --version.')
  if (!compatibleClientVersions(packageVersion, reported)) {
    throw new Error(tool + ' version ' + reported + ' is incompatible with client version ' + packageVersion
      + '. Use ' + tool + ' from a compatible Registry Stack release.')
  }
}

function generateProject(): void {
  const { values } = parseArgs({ options: {
    register: { type: 'string', multiple: true },
    products: { type: 'string' },
    'casework-project': { type: 'string', multiple: true },
    'author-profile': { type: 'string', multiple: true },
    'session-routes': { type: 'string' },
    'session-route': { type: 'string', multiple: true },
    'route-prefix': { type: 'string', multiple: true },
    preview: { type: 'boolean' },
    'preview-function': { type: 'string', multiple: true },
    'preview-machine-function': { type: 'string', multiple: true },
    'preview-public-function': { type: 'string', multiple: true },
    'preview-service-function': { type: 'string', multiple: true },
    'preview-function-secret': { type: 'string', multiple: true },
    'preview-function-connections': { type: 'string', multiple: true },
    'preview-function-store': { type: 'string', multiple: true },
    output: { type: 'string' },
    help: { type: 'boolean' },
  } })
  if (values.help) { console.log(usage); return }
  if (values['session-routes'] !== undefined || values['session-route'] !== undefined) {
    throw new Error('Checked Session route generation is unavailable. Use --register with --route-prefix member=/prefix and the public path in the Session runtime configuration.')
  }
  const caseworkOnly = values.preview && !values.register?.length && values.products === 'casework'
  if ((!values.register?.length && !caseworkOnly) || !values.output?.endsWith('.ts') || values.output.endsWith('.d.ts')) {
    throw new Error(usage)
  }

  const requested = new Map<string, { project: string; source: ProjectSource; authors: string[]; routePrefix?: string }>()
  for (const value of values.register ?? []) {
    const [member, project] = assignment(value)
    checkRegisterMember(member)
    if (requested.has(member)) throw new Error('Duplicate register member ' + member)
    const resolved = resolve(project)
    requested.set(member, { project: resolved, source: selectProjectSource(member, resolved), authors: [] })
  }
  for (const value of values['author-profile'] ?? []) {
    const [member, profile] = assignment(value)
    const entry = requested.get(member)
    if (!entry) throw new Error('Unknown register member ' + member)
    if (entry.source.kind === 'adapter') throw new Error('Adapter member ' + member + ' does not take --author-profile.')
    entry.authors.push(profile)
  }
  for (const value of values['route-prefix'] ?? []) {
    const [member, routePrefix] = assignment(value)
    const entry = requested.get(member)
    if (!entry) throw new Error('Unknown register member ' + member)
    if (entry.routePrefix !== undefined) throw new Error('Duplicate route prefix for ' + member)
    if (!validRegisterRoutePrefix(routePrefix)) throw new Error('Invalid route prefix for ' + member + '.')
    entry.routePrefix = routePrefix
  }
  const products = values.products ? values.products.split(',') : []
  const caseworkProjects = values['casework-project'] ?? []
  if (values.preview && caseworkProjects.length > 0) throw new Error('A preview reaches one Casework project.')
  const output = resolve(values.output)
  const pageFunctions = values['preview-function'] ?? []
  const machineOnlyFunctions = values['preview-machine-function'] ?? []
  const publicFunctions = values['preview-public-function'] ?? []
  const serviceFunctions = values['preview-service-function'] ?? []
  const functionSecrets = values['preview-function-secret'] ?? []
  const functionConnections = values['preview-function-connections'] ?? []
  const functionStore = values['preview-function-store'] ?? []
  if (!values.preview && pageFunctions.length + machineOnlyFunctions.length + publicFunctions.length + serviceFunctions.length
    + functionSecrets.length + functionConnections.length + functionStore.length > 0) {
    throw new Error('Preview function options require --preview.')
  }
  if (caseworkOnly && (machineOnlyFunctions.length || publicFunctions.length || serviceFunctions.length)) {
    throw new Error('A standalone Casework preview supports only signed-in page functions.')
  }
  const [primary] = requested
  const routedRegisters = Object.fromEntries([...requested].flatMap(([member, register]) => {
    const reference = /^\/registry\/([a-z][a-z0-9_-]{0,63})$/u.exec(register.routePrefix ?? '')?.[1]
    return reference === undefined ? [] : [[reference, { member, kind: register.source.kind }]]
  }))
  const previewProduct = values.preview && (caseworkOnly
    || (primary?.[1].source.kind === 'breg' && Object.keys(routedRegisters).length === requested.size))
  if (values.preview && (!previewProduct || basename(output) !== 'service.ts')) {
    throw new Error('Preview generation requires service.ts and either Casework alone or a primary BReg register with a distinct /registry/<id> prefix per register.')
  }
  const parseProducts = (id: string, declared: string | undefined) => {
    const products: Record<string, string> = Object.create(null)
    for (const pair of declared === undefined || declared === '' ? [] : declared.split(',')) {
      const [reference = '', kind = '', ...rest] = pair.split(':')
      if (!/^[a-z][a-z0-9_-]{0,63}$/u.test(reference) || !kind || rest.length > 0 || Object.hasOwn(products, reference)) {
        throw new Error('Invalid products for preview function ' + id + '. Write id=product:kind,...')
      }
      products[reference] = kind
    }
    return products
  }
  const previewFunctions: Record<string, PreviewFunction> = Object.create(null)
  for (const [value, caller] of [...pageFunctions.map(value => [value, 'page'] as const),
    ...machineOnlyFunctions.map(value => [value, 'machine'] as const),
    ...publicFunctions.map(value => [value, 'public'] as const)]) {
    const page = caller === 'page'
    const [id = '', declared] = value.split(/=(.*)/su)
    if (!/^[a-z][a-z0-9_-]{0,63}$/u.test(id) || (!page && declared !== undefined)) throw new Error('Invalid preview function ID.')
    if (Object.hasOwn(previewFunctions, id)) throw new Error('Duplicate preview function ID: ' + id)
    previewFunctions[id] = { page, public: caller === 'public', products: parseProducts(id, declared) }
  }
  for (const value of serviceFunctions) {
    const [id = '', declared] = value.split(/=(.*)/su)
    const entry = previewFunctions[id]
    if (!entry || entry.serviceProducts !== undefined || !declared) {
      throw new Error('A service product list must name one preview function and at least one product.')
    }
    entry.serviceProducts = parseProducts(id, declared)
  }
  for (const value of functionSecrets) {
    const [id, names] = assignment(value)
    const entry = previewFunctions[id]
    const secrets = names.split(',')
    if (secrets.some(secret => secret.startsWith('connection-'))) {
      throw new Error('The connection- prefix is reserved for connection credentials.')
    }
    if (!entry || entry.secrets !== undefined || new Set(secrets).size !== secrets.length
      || secrets.some(secret => !/^[a-z][a-z0-9-]{0,62}$/u.test(secret))) {
      throw new Error('Expected unique secret names for a declared preview function. Write id=secret,...')
    }
    entry.secrets = secrets
  }
  for (const value of functionConnections) {
    const [id, declared] = assignment(value)
    const entry = previewFunctions[id]
    const invalid = () => new Error('Expected connection descriptors for a declared preview function. Write id=[{"name":"ledger","kind":"postgres"}].')
    if (!entry || entry.connections !== undefined) throw invalid()
    let connections: unknown
    try {
      connections = JSON.parse(declared)
    } catch {
      throw invalid()
    }
    if (!Array.isArray(connections) || connections.some(connection => !connection
      || typeof connection.name !== 'string' || !['postgres', 'tcp'].includes(connection.kind)
      || Object.keys(connection).length !== 2)) throw invalid()
    entry.connections = connections
  }
  for (const value of functionStore) {
    const [id, declared] = assignment(value)
    const entry = previewFunctions[id]
    const invalid = () => new Error('Expected store collection names for a declared preview function. Write id=["cursors"].')
    if (!entry || entry.store !== undefined) throw invalid()
    let store: unknown
    try {
      store = JSON.parse(declared)
    } catch {
      throw invalid()
    }
    if (!Array.isArray(store) || store.some(collection => typeof collection !== 'string')) throw invalid()
    entry.store = store
  }
  const previewServer = join(dirname(output), 'server.ts')
  const previewRoutes = join(dirname(output), 'routes.ts')
  outsidePackage(output)
  for (const member of requested.keys()) outsidePackage(output.slice(0, -3) + '.' + member + '.ts')

  if (previewProduct) {
    outsidePackage(previewServer)
    outsidePackage(previewRoutes)
  }

  checkInstalledClient(physicalPath(output))
  const bregCompiler = process.env.RSTACK_BREGCTL_BIN || 'bregctl'
  const adapterCompiler = process.env.RSTACK_ADAPTERCTL_BIN || 'adapterctl'
  if ([...requested.values()].some(({ source }) => source.kind === 'breg')) {
    checkCompilerVersion('bregctl', bregCompiler)
  }
  if ([...requested.values()].some(({ source }) => source.kind === 'adapter' && source.compiledOpenApi === undefined)) {
    checkCompilerVersion('adapterctl', adapterCompiler)
  }
  const workspace = mkdtempSync(join(tmpdir(), 'registry-openapi-'))
  const registers: Record<string, RegisterDescription> = Object.create(null)
  const settings: Record<string, NonNullable<ServiceSettings['registers']>[string]> = Object.create(null)
  const generated = new Map<string, string>()
  try {
    for (const [member, { project, source: projectSource, authors, routePrefix }] of requested) {
      let openapi: string
      if (projectSource.kind === 'adapter') {
        if (projectSource.compiledOpenApi !== undefined) {
          openapi = projectSource.compiledOpenApi
        } else {
          openapi = join(workspace, member + '.openapi.json')
          const result = spawnSync(adapterCompiler,
            ['compile', project, '--output', openapi], { stdio: ['ignore', 'inherit', 'inherit'] })
          if (result.error) throw missingCompiler('adapterctl', result.error) ?? result.error
          if (result.status !== 0) {
            throw new Error('adapterctl could not compile adapter ' + member + ' (' + (result.status ?? result.signal) + ').')
          }
        }
      } else {
        const artifacts = join(workspace, member)
        const result = spawnSync(bregCompiler,
          ['generate', 'openapi', project, '--output', artifacts], { stdio: ['ignore', 'inherit', 'inherit'] })
        if (result.error) throw missingCompiler('bregctl', result.error) ?? result.error
        if (result.status !== 0) {
          throw new Error('bregctl could not compile register ' + member + ' (' + (result.status ?? result.signal) + ').')
        }
        openapi = join(artifacts, 'generated', 'openapi.json')
      }
      const source = join(workspace, member + '.ts')
      const module = output.slice(0, -3) + '.' + member + '.ts'
      const register = (projectSource.kind === 'adapter' ? 'adapter-project-' : 'breg-project-') + generated.size
      const code = generate(readFileSync(openapi, 'utf8'), {
        breg: projectSource.kind === 'breg', product: member,
      })
      writeFileSync(source, code)
      generated.set(module, code)
      registers[member] = projectSource.kind === 'adapter'
        ? { register, kind: 'adapter' }
        : { register, authorProfiles: previewProduct && !hasProposalOperations(code) ? [] : authors }
      settings[member] = { source, import: './' + basename(module, '.ts') + '.js', routePrefix }
    }
    const service = generateService({
      registers: previewProduct && primary ? { [primary[0]]: registers[primary[0]]! } : registers,
      products: previewProduct && primary ? [] : products,
      caseworkProjects,
    }, {
      registers: settings,
      entry: previewProduct ? 'preview-page' : undefined,
    })
    if (previewProduct) {
      const server = generateService({ registers, products }, {
        registers: Object.fromEntries(Object.entries(settings).map(([name, setting]) => [name, { ...setting, routePrefix: undefined }])),
        entry: 'preview-server',
      })
      generated.set(previewServer, server + '\n'
        + generatePreviewFunctionBinding({ registers: routedRegisters, products, functions: previewFunctions }))
      generated.set(previewRoutes, generatePreviewRoutes(Object.keys(previewFunctions).filter(id => previewFunctions[id]!.page)))
    }
    const parent = dirname(output)
    mkdirSync(parent, { recursive: true })
    const staging = mkdtempSync(join(parent, '.registry-client-'))
    try {
      for (const [path, code] of generated) writeFileSync(join(staging, basename(path)), code)
      const stagedService = join(staging, basename(output))
      writeFileSync(stagedService, service)
      for (const path of generated.keys()) renameSync(join(staging, basename(path)), path)
      renameSync(stagedService, output)
    } finally {
      rmSync(staging, { recursive: true, force: true })
    }
  } finally {
    rmSync(workspace, { recursive: true, force: true })
  }
}

try {
  if (Number(process.versions.node.split('.')[0]) < 24) {
    throw new Error('registry-generate requires Node.js 24 or later.')
  }
  generateProject()
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error))
  process.exitCode = 1
}

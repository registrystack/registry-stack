import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { cp, lstat, mkdir, readFile, realpath, symlink, writeFile } from 'node:fs/promises'
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { promisify } from 'node:util'
import { build } from 'esbuild'
import ts from 'typescript'
import {
  artifactDirectory, functionProducts, functionServiceProducts, manifestFunctionLimits, localId, machineFunctions, productKinds, versionLine,
} from './config.mjs'
import { collectStaticFiles, isApiPath, previewPolicy } from './gateway.mjs'
import { collectConnectionMigrations, projectManifestConnections, writeConnectionMigrations } from './migrations.mjs'
import { staticContentType, staticPathSegment } from './static-files.mjs'

const runFile = promisify(execFile)
const clientPackage = dirname(artifactDirectory)

function inside(root, file) {
  const local = relative(root, file)
  return local && local !== '..' && !local.startsWith('..' + sep) && !isAbsolute(local)
}

async function checkedSource(root, path) {
  if (!isAbsolute(path) || path !== await realpath(path) || !inside(root, path)) {
    throw new Error('A preview source resolves outside the checked project.')
  }
  return path
}

async function copySource(path, target, { exclude, staticAssets = false } = {}) {
  await cp(path, target, {
    recursive: true,
    async filter(source) {
      if (source === exclude) return false
      if (source !== path) {
        const name = relative(dirname(source), source)
        if (name.startsWith('.') || name === 'node_modules') return false
      }
      const metadata = await lstat(source)
      if (!metadata.isDirectory() && !metadata.isFile()) {
        throw new Error('Preview sources must be regular files and directories.')
      }
      if (!staticAssets || source === path) return true
      const name = relative(dirname(source), source)
      const route = '/' + relative(path, source).split(sep).join('/')
      return !isApiPath(route) && staticPathSegment.test(name)
        && (metadata.isDirectory() || staticContentType(name) !== undefined)
    },
  })
}

// An actors preview names no Proposal author: each actor's gateway pins its own
// BReg profile, so only actors with a Proposal start route supply profiles. The
// function binding gets a typed client for each product kind a function
// declares besides BReg, and names each function's products with their kinds.
export function generatorArguments(plan, staged) {
  const { id, member, profile } = plan.product
  const project = plan.sourceProject ?? plan.product.project
  const kinds = productKinds(plan)
  const caseworkOnly = kinds.get(id) === 'casework'
  const declared = functionProducts(plan)
  const service = functionServiceProducts(plan)
  const publicFunctions = new Set(plan.preview.publicFunctions ?? [])
  const used = new Set([...Object.values(declared).flat(), ...Object.values(service).flatMap(entry => entry.products)]
    .map(product => kinds.get(product)))
  if (caseworkOnly) used.add('casework')
  const products = [...used].filter(kind => kind !== 'breg' && kind !== 'adapter').sort()
  // A function only a webhook calls is generated as a non-person function,
  // like one only machines call. The policy, not the generator, decides who
  // may call it.
  const webhookOnly = (plan.preview.webhookFunctions ?? []).filter(name =>
    !plan.preview.functions.includes(name) && !(plan.preview.coordinatorFunctions ?? []).includes(name))
  const nonPerson = [...(plan.preview.coordinatorFunctions ?? []), ...webhookOnly]
  for (const name of nonPerson) {
    if (declared[name].length > 0) {
      throw new Error('Function ' + name + ' has no person caller, so it declares no products to act on as its caller.')
    }
  }
  const pageFunction = name => declared[name].length === 0
    ? name : name + '=' + declared[name].map(product => product + ':' + kinds.get(product)).join(',')
  return [
    join(clientPackage, 'registry-generate.js'),
    ...(caseworkOnly ? [] : ['--register', member + '=' + project, '--route-prefix', member + '=/registry/' + id]),
    ...(plan.registers ?? []).flatMap(register => ['--register', register.member + '=' + (plan.sourceProjects?.[register.id] ?? register.project),
      '--route-prefix', register.member + '=/registry/' + register.id]),
    ...(used.has('adapter') ? ['--register', 'adapter=' + plan.adapterProject, '--route-prefix', 'adapter=/registry/adapter'] : []),
    ...(plan.preview.actors === undefined ? [profile].filter(author => author !== null) : plan.proposalAuthorProfiles ?? [])
      .flatMap(author => ['--author-profile', member + '=' + author]),
    ...(products.length ? ['--products', products.join(',')] : []),
    '--preview', ...plan.preview.functions.flatMap(name => publicFunctions.has(name)
      ? ['--preview-public-function', name] : ['--preview-function', pageFunction(name)]),
    ...nonPerson.flatMap(name => ['--preview-machine-function', name]),
    ...Object.entries(service).flatMap(([name, entry]) => ['--preview-service-function',
      name + '=' + entry.products.map(product => product + ':' + kinds.get(product)).join(',')]),
    ...(plan.manifestFunctions ?? []).flatMap(({ id: name, secrets }) => secrets?.length
      ? ['--preview-function-secret', name + '=' + secrets.join(',')] : []),
    ...(plan.manifestFunctions ?? []).flatMap(({ id: name, connections }) => connections?.length
      ? ['--preview-function-connections', name + '=' + JSON.stringify(connections)] : []),
    ...(plan.manifestFunctions ?? []).flatMap(({ id: name, store }) => store?.length
      ? ['--preview-function-store', name + '=' + JSON.stringify(store)] : []),
    '--output', join(staged, 'generated', 'service.ts'),
  ]
}

export function generationError(stderr) {
  const diagnostic = stderr.trim()
  if (/cannot start Proposals/u.test(diagnostic)) {
    return new Error(diagnostic + '\nSelect a preview actor whose BReg profile can start Proposals.')
  }
  return new Error(diagnostic || 'Preview client generation failed. Check the project and install matching product tools.')
}

async function runGenerator(plan, staged) {
  try {
    await runFile(process.execPath, generatorArguments(plan, staged),
      { cwd: staged, timeout: 90_000, maxBuffer: 1024 * 1024 })
  } catch (error) {
    throw generationError(String(error.stderr ?? ''))
  }
}

function typecheck(page, functions, staged) {
  const generated = join(staged, 'generated', 'server.ts')
  const program = ts.createProgram([...(page ? [page] : []), ...functions.map(([, path]) => path), ...(ts.sys.fileExists(generated) ? [generated] : [])], {
    noEmit: true,
    strict: true,
    allowImportingTsExtensions: true,
    target: ts.ScriptTarget.ES2023,
    module: ts.ModuleKind.NodeNext,
    lib: ['lib.es2023.d.ts', 'lib.dom.d.ts', 'lib.dom.iterable.d.ts'],
    skipLibCheck: true,
  })
  const inputs = program.getSourceFiles().map(source => relative(staged, source.fileName))
  const errors = ts.getPreEmitDiagnostics(program)
  if (errors.length > 0) {
    const details = errors.slice(0, 10).map(({ file, start, code }) => {
      if (!file || start === undefined || !inside(staged, file.fileName)) return 'TS' + code
      const { line, character } = file.getLineAndCharacterOfPosition(start)
      return `${relative(staged, file.fileName)}:${line + 1}:${character + 1} TS${code}`
    })
    throw new Error('Preview TypeScript check failed.\n' + details.join('\n'))
  }
  if (!ts.sys.fileExists(generated)) return inputs
  const checker = program.getTypeChecker()
  const packageBinding = ts.sys.realpath(join(staged, 'node_modules', '@registrystack', 'client', 'dist', 'functions', 'index.d.ts'))
  for (const [name, path] of functions) {
    const exported = program.getSourceFile(path)?.statements.find(statement => ts.isExportAssignment(statement))
    const call = exported?.expression
    const reference = call && ts.isCallExpression(call) ? call.expression : undefined
    const symbol = reference && checker.getSymbolAtLocation(reference)
    const target = symbol && symbol.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(symbol) : symbol
    const binding = target?.name === 'defineFunction' && target.declarations?.some(declaration => {
      const file = ts.sys.realpath(declaration.getSourceFile().fileName)
      return file === generated || file === packageBinding
    })
    const literal = call && ts.isCallExpression(call) ? call.arguments[0] : undefined
    if (!binding || !literal || !ts.isStringLiteralLike(literal) || literal.text !== name) {
      throw new Error('functions/' + name + '/index.ts must export default defineFunction(' + JSON.stringify(name) + ', handler).')
    }
  }
  return inputs
}

async function bundle(options) {
  try {
    return await build({ ...options, bundle: true, logLevel: 'silent' })
  } catch {
    throw new Error('Preview bundle failed. Check the page and function imports.')
  }
}

async function stagePreview(plan, directory, buildPage, generation) {
  const workspace = await realpath(plan.workspaceRoot)
  const serviceFile = await checkedSource(workspace, plan.file)
  const project = dirname(serviceFile)
  const ui = await checkedSource(project, plan.ui.project)
  const output = plan.ui.output
  if (output !== resolve(output) || !inside(ui, output)) {
    throw new Error('The preview output must resolve below the UI project.')
  }
  const policy = previewPolicy(plan.preview)
  if (!plan.functions || typeof plan.functions !== 'object' || Array.isArray(plan.functions)) {
    throw new Error('Declare each preview function in the service inventory.')
  }
  const inventory = Object.entries(plan.functions)
  const selected = new Set([...policy.functions, ...policy.coordinatorFunctions, ...policy.webhookFunctions])
  if ((!selected.size && inventory.length) || inventory.some(([name]) => !localId.test(name)) ||
    [...selected].some(name => !Object.hasOwn(plan.functions, name))) {
    throw new Error('Declare each preview function in the service inventory.')
  }
  for (const [name, path] of inventory) {
    if (path !== join(project, 'functions', name, 'index.ts')) {
      throw new Error('Preview function paths must match their declared entries.')
    }
    await checkedSource(project, path)
  }
  // A pending Session declaration uses the active Session build's staged bytes.
  // The source tree still supplies the function and page inputs above.
  let declarationFile = serviceFile
  if (plan.useLiveDeclaration === true) {
    if (!generation) throw new Error('Only a preview reload can use the live declaration.')
    const run = await realpath(dirname(directory))
    const active = plan.liveDeclarationGeneration ?? 1
    if (!Number.isSafeInteger(active) || active < 1) throw new Error('Invalid live declaration generation.')
    const artifact = active === 1 ? 'application-preview' : 'generation-' + active
    declarationFile = await checkedSource(run, join(run, artifact, 'service.yaml'))
    if (!(await lstat(declarationFile)).isFile()) {
      throw new Error('The run needs its original service declaration.')
    }
  }
  const declaration = await readFile(declarationFile)
  if (createHash('sha256').update(declaration).digest('hex') !== plan.declarationDigest) {
    throw new Error('The service declaration changed after it was checked. Start again.')
  }
  if (plan.adapterProject !== undefined) await checkedSource(workspace, plan.adapterProject)
  for (const register of plan.registers ?? []) {
    await checkedSource(workspace, register.project)
    if (plan.sourceProjects?.[register.id] !== undefined
      && plan.sourceProjects[register.id] !== join(dirname(directory), 'project-' + register.id, 'breg-preview-source')) {
      throw new Error('The preview needs its run-owned BReg sources.')
    }
  }
  functionProducts(plan)
  manifestFunctionLimits(plan.preview, plan.manifestFunctions ?? [])
  machineFunctions(plan)
  const migrations = await collectConnectionMigrations(plan.connections, workspace)

  await mkdir(directory, { mode: 0o700 })
  await writeFile(join(directory, 'service.yaml'), declaration, { flag: 'wx', mode: 0o600 })
  await writeConnectionMigrations(migrations, directory)
  const staged = join(directory, 'project')
  const staticOutput = join(staged, relative(project, output))
  const stagedUi = join(staged, relative(project, ui))
  await mkdir(staged, { mode: 0o700 })
  await copySource(ui, stagedUi, { exclude: output })
  if (inventory.length) await copySource(join(project, 'functions'), join(staged, 'functions'))
  await writeFile(join(staged, 'package.json'), '{"type":"module"}\n', { flag: 'wx' })

  const installedModules = join(project, 'node_modules')
  const installedClient = join(installedModules, '@registrystack', 'client')
  if (await realpath(installedClient).catch(error => {
    if (error.code !== 'ENOENT') throw error
    return undefined
  }) === clientPackage) {
    // Use the dependencies already installed from the service lockfile.
    await symlink(installedModules, join(staged, 'node_modules'), 'dir')
  } else {
    // Also allow building from the Registry Stack source package itself.
    const stagedModules = join(staged, 'node_modules', '@registrystack')
    await mkdir(stagedModules, { recursive: true })
    await symlink(clientPackage, join(stagedModules, 'client'), 'dir')
  }
  return {
    entries: inventory.filter(([name]) => selected.has(name))
      .map(([name, path]) => [name, join(staged, relative(project, path))]),
    pageEntry: !buildPage ? undefined : join(stagedUi, 'src', 'page.ts'), publicInput: join(stagedUi, 'public'),
    staged, staticOutput, policy,
  }
}

// The bundle manifest. It leaves out the primary project's absolute path and
// replaces workspace migration directories with packaged bundle paths, so the
// bytes do not depend on where the project was built. Each built function is
// the item the plan lists for it: its module, secrets and limits.
export function previewManifest(plan, functions, staticOutput) {
  const { project: _project, ...product } = plan.product
  const declared = functionProducts(plan)
  const items = plan.manifestFunctions ?? []
  if (items.length !== functions.length || items.some((item, index) => item?.id !== functions[index])) {
    throw new Error('The plan lists other manifest functions than the preview builds.')
  }
  const connections = projectManifestConnections(plan.connections)
  return JSON.stringify({
    version: versionLine,
    declarationDigest: plan.exportDeclarationDigest ?? plan.declarationDigest,
    serviceId: plan.serviceId,
    ...(connections !== undefined && { connections }),
    ...(plan.store !== undefined && { store: { collections: plan.store.collections } }),
    product,
    routeProducts: plan.routeProducts ?? [],
    preview: plan.preview,
    functions: items,
    functionProducts: Object.fromEntries(functions.map(name => [name, declared[name]])),
    ...(plan.functionServiceProducts && { functionServiceProducts: functionServiceProducts(plan) }),
    machineFunctions: machineFunctions(plan),
    staticOutput,
  }) + '\n'
}

export async function buildPreview(plan, directory, { generation = false, devUi = false } = {}) {
  if (!isAbsolute(directory) || !localId.test(plan.product?.id)
    || (plan.product.profile !== null && typeof plan.product.profile !== 'string')) {
    throw new Error('The preview build needs a checked plan and absolute artifact directory.')
  }
  const workspace = await realpath(plan.workspaceRoot)
  if (plan.product.project !== workspace) await checkedSource(workspace, plan.product.project)
  if (plan.sourceProject !== undefined) {
    const run = await realpath(dirname(directory))
    if (plan.sourceProject !== join(run, 'breg-preview-source')) {
      throw new Error('The preview needs its run-owned BReg source.')
    }
    await checkedSource(run, plan.sourceProject)
  }
  const buildPage = !devUi && plan.ui.build === undefined
  const { entries, pageEntry, publicInput, staged, staticOutput, policy } = await stagePreview(plan, directory, buildPage, generation)
  await runGenerator(plan, staged)
  // Include type-only inputs as well as modules emitted by the bundler.
  const sourceInputs = typecheck(pageEntry, entries, staged)
  if (devUi && !generation) await mkdir(staticOutput, { recursive: true })
  if (buildPage) {
    await copySource(publicInput, staticOutput, { staticAssets: true })

    const browser = await bundle({
      absWorkingDir: staged,
      preserveSymlinks: true,
      entryPoints: [pageEntry],
      outfile: join(staticOutput, 'app.js'),
      format: 'iife',
      platform: 'browser',
      target: 'es2022',
      metafile: true,
      write: false,
    })
    if (Object.keys(browser.metafile.inputs).some(path => path === 'generated/server.ts' || path.startsWith('functions/'))) {
      throw new Error('The preview page can import generated/service.ts and generated/routes.ts. Keep function code server-side.')
    }
    sourceInputs.push(...Object.keys(browser.metafile.inputs))
    await writeFile(join(staticOutput, 'app.js'), browser.outputFiles[0].contents, { flag: 'wx' })
    if (!(await collectStaticFiles(staticOutput)).has(policy.page)) {
      throw new Error('The preview output is missing the configured HTML page.')
    }
  }
  if (!devUi && plan.ui.build !== undefined) {
    const output = await checkedSource(plan.ui.project, plan.ui.output)
    await copySource(output, staticOutput, { staticAssets: true })
    if (!(await collectStaticFiles(staticOutput)).has(policy.page)) {
      throw new Error('ui.build did not produce the configured HTML page in ui.output.')
    }
  }
  // The binding must run before any module the author imports can capture fetch.
  const binding = join(staged, 'generated', 'server.ts')
  const functionEntries = await Promise.all(entries.map(async ([name, path]) => {
    if (!ts.sys.fileExists(binding)) return ['functions/' + name, path]
    const entry = join(staged, 'generated', 'preview-entry-' + name + '.ts')
    await writeFile(entry, "import './server.ts'\nexport { default } from '../functions/" + name + "/index.ts'\n", { flag: 'wx' })
    return ['functions/' + name, entry]
  }))
  const compiled = (!generation || functionEntries.length) ? await bundle({
    // Resolve paths from the staged project, and keep the staged
    // node_modules link rather than its target, so the module comments name
    // only staged paths: the same wherever the run directory and the project
    // checkout are, and free of host directories.
    absWorkingDir: staged,
    preserveSymlinks: true,
    plugins: [{
      name: 'service-function-binding',
      setup(builder) {
        builder.onResolve({ filter: /^@registrystack\/client\/functions$/ }, args =>
          args.importer === binding ? undefined : { path: binding })
      },
    }],
    entryPoints: {
      ...(!generation && {
        run: join(artifactDirectory, 'run.mjs'),
        configure: join(artifactDirectory, 'configure.mjs'),
        'function-child': join(artifactDirectory, 'function-child.mjs'),
      }),
      ...Object.fromEntries(functionEntries),
    },
    outdir: directory,
    outExtension: { '.js': '.mjs' },
    format: 'esm',
    platform: 'node',
    target: 'node24',
    metafile: true,
  }) : undefined
  const inputs = new Set()
  const recordInput = input => {
    if (inside(staged, resolve(staged, input)) && !/(?:^|\/)(?:generated|node_modules)\//u.test(input)) inputs.add(input)
  }
  for (const input of sourceInputs) recordInput(input)
  for (const [file, output] of Object.entries(compiled?.metafile.outputs ?? {})) {
    if (!file.endsWith('.mjs') || !resolve(staged, file).startsWith(join(directory, 'functions') + sep)) continue
    for (const input of Object.keys(output.inputs)) recordInput(input)
  }
  await writeFile(join(directory, 'function-inputs.json'), JSON.stringify([...inputs].sort()) + '\n',
    { flag: 'wx', mode: 0o600 })
  await writeFile(join(directory, 'manifest.json'),
    previewManifest(plan, entries.map(([name]) => name), relative(directory, staticOutput)),
    { flag: 'wx', mode: 0o600 })
}

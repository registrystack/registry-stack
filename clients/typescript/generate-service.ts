import { readFileSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { checkOutput } from './generate.ts'
import { generatedVersionComment, packageName, packageVersion } from './generator-package.ts'

export interface RegisterDescription {
  register: string
  /** The Proposal author profiles, with the default first. */
  authorProfiles?: readonly string[]
  /** Defaults to 'breg'. Adapter members are server-only and take no access profile or Proposals. */
  kind?: 'breg' | 'adapter'
}

export interface ServiceDescription {
  registers: Readonly<Record<string, RegisterDescription>>
  products: readonly string[]
}

export interface ServiceSettings {
  /** Import path of core.ts from the generated file. */
  coreImport?: string
  /** Import path prefix of the generated product modules from the generated file. */
  modulesImport?: string
  /** Import path of the task helpers (`tasks/index.ts`) from the generated file. */
  tasksImport?: string
  /** File path of the register's generated module, read to see whether it has Proposal operations. */
  registers?: Readonly<Record<string, { source?: string; import?: string; routePrefix?: string }>>
  /** Suffix of generated product imports. */
  modulesExtension?: string
  /** A preview publishes its caller binding in a separate, server-only module. */
  entry?: 'preview-page' | 'preview-server'
}

// Canonical order. The page entry offers every product except the ones listed in `serverOnly`.
const productClients = {
  casework: 'CaseworkClient',
  coordinator: 'CoordinatorClient',
  documents: 'DocumentsClient',
  evidence: 'EvidenceClient',
  'evidence-oid4vci': 'Oid4vciClient',
  messaging: 'MessagingClient',
  scheduling: 'SchedulingClient',
} as const
const serverOnly: readonly string[] = ['coordinator', 'evidence-oid4vci', 'messaging']

function proposalStartRows(source: string): string[] {
  return source.match(/^ {2}"actions\.[^"]+\.start": .*$/gmu) ?? []
}

export function hasProposalOperations(source: string): boolean {
  return proposalStartRows(source).length > 0 || /^ {2}"proposals\.get": /mu.test(source)
}

function registerDetails(member: string, { register, kind, authorProfiles: authors }: Required<RegisterDescription>, source: string) {
  if (kind === 'adapter') {
    if (!/^adapter-[a-z0-9]+(-[a-z0-9]+)*$/u.test(register)) {
      throw new Error('Invalid Adapter module ' + register)
    }
    if (authors.length > 0) {
      throw new Error('Adapter member ' + member + ' does not support authorProfiles.')
    }
    return false
  }
  if (!/^breg-[a-z0-9]+(-[a-z0-9]+)*$/u.test(register)) {
    throw new Error('Invalid BReg register module ' + register)
  }
  const registerText = readFileSync(source, 'utf8')
  // The operations table declares the profiles for each start, independently of Proposal reads.
  const startRows = proposalStartRows(registerText)
  const hasProposals = hasProposalOperations(registerText)
  if (hasProposals && authors.length === 0) {
    throw new Error('The register ' + member + ' has Proposals, so the service description needs authorProfiles.')
  }
  const granted = new Set<string>()
  for (const row of startRows) {
    const type = /"accessProfile"\??: ([^;}]+)/u.exec(row)?.[1]
    for (const literal of type?.match(/"(?:[^"\\]|\\.)*"/gu) ?? []) granted.add(JSON.parse(literal))
  }
  for (const author of authors) {
    if (!granted.has(author)) {
      throw new Error('The authorProfile ' + JSON.stringify(author) + ' cannot start Proposals in ' + member
        + '. Profiles granted Proposal start: ' + ([...granted].sort().join(', ') || 'none') + '.')
    }
  }
  if (new Set(authors).size !== authors.length) throw new Error('List each author profile for ' + member + ' only once.')
  return registerText.includes('export interface ProposalActions {')
}

const productField = (product: string) => product === 'evidence-oid4vci' ? 'oid4vci' : product

export function checkRegisterMember(name: string): void {
  const products = Object.keys(productClients)
  const reserved = [...products, ...products.map(productField), ...Object.getOwnPropertyNames(Object.prototype), 'then']
  if (reserved.includes(name)) throw new Error('Register member name clashes with ' + name)
  if (!/^[a-zA-Z][a-zA-Z0-9_]*$/u.test(name)) throw new Error('Invalid register member name ' + name)
}

export function generateService(description: ServiceDescription, settings: ServiceSettings = {}): string {
  const { registers } = description
  const previewPage = settings.entry === 'preview-page'
  const pageEntry = settings.entry !== 'preview-server'
  const serverEntry = !previewPage
  const products = [...description.products]
  const known = Object.keys(productClients)
  for (const product of products) {
    if (!known.includes(product)) throw new Error('Unknown product ' + product)
  }
  for (const product of products) {
    if (products.indexOf(product) !== products.lastIndexOf(product)) throw new Error('Product ' + product + ' is listed twice')
  }
  const registerSettings = settings.registers
  const memberEntries = Object.entries(registers).map(([name, { register, kind, authorProfiles }], index) => ({
    name, register, kind: kind ?? 'breg', index, authorProfiles: [...(authorProfiles ?? [])],
    setting: Object.hasOwn(registerSettings ?? {}, name) ? { ...registerSettings?.[name] } : undefined,
  }))
  if (memberEntries.length === 0) throw new Error('Declare at least one register member.')
  const installed = known.filter(product => products.includes(product)) as Array<keyof typeof productClients>
  const shared = installed.filter(product => !serverOnly.includes(product))
  const server = installed.filter(product => serverOnly.includes(product))
  const members = memberEntries.map(member => {
    checkRegisterMember(member.name)
    const source = member.setting?.source ?? fileURLToPath(new URL('./generated/' + member.register + '.ts', import.meta.url))
    return { ...member, hasTypedProposals: registerDetails(member.name, member, source) }
  })
  const bregMembers = members.filter(member => member.kind === 'breg')
  const adapterMembers = members.filter(member => member.kind === 'adapter')
  const hasProfileShorthand = bregMembers.length === 1
  const typed = members.filter(member => member.hasTypedProposals)
  const typedNames = new Set(typed.map(({ name }) => name))
  const proposalTypeName = (name: string) => {
    const capitalized = name.charAt(0).toUpperCase() + name.slice(1)
    // Keep case-distinct register members distinct in the generated exports.
    return (typedNames.has(capitalized) ? name : capitalized) + 'Proposal'
  }
  const hasAuthors = members.some(member => member.authorProfiles.length > 0)
  const core = settings.coreImport ?? packageName + '/core'
  const modules = settings.modulesImport ?? packageName + '/products/'
  const tasks = settings.tasksImport ?? packageName + '/tasks'
  const extension = settings.modulesExtension ?? ''
  const registerImports = members.map(({ register, index, setting, kind, hasTypedProposals }) =>
    'import { Client as Register' + index
    + (kind === 'breg' ? ', type AccessProfile as Profile' + index : '')
    + (hasTypedProposals ? ', type ProposalActions as Actions' + index : '') + ' } from '
    + JSON.stringify(setting?.import ?? modules + register + extension))
  const memberFactories = members.flatMap(({ name, index, setting, kind, authorProfiles: authors, hasTypedProposals }) => {
    if (kind === 'adapter') {
      return [
        'function member' + index + '(transport: Transport, options?: AdapterOptions) {',
        '  return new Register' + index + '(transport.register(options?.routePrefix ?? '
          + JSON.stringify(setting?.routePrefix ?? '') + '))',
        '}',
        '',
      ]
    }
    const commandType = hasTypedProposals ? ' as TypedProposalCommands<Actions' + index + '>' : ''
    return [
      'function member' + index + '(transport: Transport, options?: RegisterOptions<Profile' + index + '>) {',
      '  const register = new Register' + index + '(transport.register(options?.routePrefix ?? '
        + JSON.stringify(setting?.routePrefix ?? '') + ', options?.profile))',
      ...(authors.length === 0 ? ['  return register'] : [
        '  type AuthorProfile = ' + authors.map(author => JSON.stringify(author)).join(' | '),
        '  const allowedProfiles: readonly AuthorProfile[] = ' + JSON.stringify(authors),
        '  const commandsFor = (accessProfile: AuthorProfile) => proposalCommands(register, { accessProfile })' + commandType,
        '  const commands = new Map<AuthorProfile, ReturnType<typeof commandsFor>>()',
        '  function proposalsAs(profile: AuthorProfile) {',
        '    if (!allowedProfiles.includes(profile)) throw new TypeError("Choose a declared Proposal author profile for ' + name + '.")',
        '    let proposals = commands.get(profile)',
        '    if (proposals === undefined) {',
        '      proposals = commandsFor(profile)',
        '      commands.set(profile, proposals)',
        '    }',
        '    return proposals',
        '  }',
        '  return Object.assign(register, { proposals: proposalsAs(' + JSON.stringify(authors[0]) + '), proposalsAs })',
      ]),
      '}',
      '',
    ]
  })
  // A page offers the review task commands on Casework. A server client calls Casework directly.
  const pageReviews = pageEntry && installed.includes('casework')
  const helpers = [...(hasAuthors ? ['proposalCommands'] : []), ...(typed.length ? ['type TypedProposalCommands'] : []),
    ...(installed.includes('documents') ? ['documentCommands'] : []), ...(pageReviews ? ['caseworkCommands'] : [])]
  const fields = (list: readonly (keyof typeof productClients)[], page = false) =>
    list.map(product => {
      const client = 'new ' + productClients[product] + '(transport)'
      const value = product === 'documents' ? 'documentCommands(' + client + ')'
        : product === 'casework' && page ? 'withReviews(' + client + ')' : client
      return '    ' + productField(product) + ': ' + value + ','
    })
  const optionTypes = adapterMembers.length === 0
    ? [
        'type RegisterOptions<Profile> = { routePrefix?: string; profile?: Profile }',
        'type ServiceClientOptions = Omit<ClientOptions, "token" | "profile"> & {',
        ...(hasProfileShorthand ? ['  profile?: Profile0'] : []),
        '  registers?: {',
        ...members.map(({ name, index }) => '    ' + name + '?: RegisterOptions<Profile' + index + '>'),
        '  }',
        '}',
        '',
        '/** The options a page client takes. There is no `token`: the page\'s session part signs each call. */',
        ...(previewPage
          ? ['export type PageClientOptions = Omit<ServiceClientOptions, "baseUrl" | "registers">']
          : ['export type PageClientOptions = ServiceClientOptions']),
        '',
        ...(serverEntry ? [
          '/** The options a server client takes. `token` runs on each call for a bearer credential. */',
          'export type ServerClientOptions = ServiceClientOptions & { token: () => string | Promise<string> }',
        ] : []),
      ]
    : [
        ...(bregMembers.length ? ['type RegisterOptions<Profile> = { routePrefix?: string; profile?: Profile }'] : []),
        'type AdapterOptions = { routePrefix?: string }',
        'type ServiceClientOptions = Omit<ClientOptions, "token" | "profile">' + (hasProfileShorthand ? ' & { profile?: Profile' + bregMembers[0]!.index + ' }' : ''),
        '',
        '/** The options a page client takes. There is no `token`: the page\'s session part signs each call. */',
        'export type PageClientOptions = ServiceClientOptions' + (bregMembers.length ? ' & {\n  registers?: {\n'
          + bregMembers.map(({ name, index }) => '    ' + name + '?: RegisterOptions<Profile' + index + '>').join('\n')
          + '\n  }\n}' : ''),
        '',
        '/** The options a server client takes. `token` runs on each call for a bearer credential. */',
        'export type ServerClientOptions = ServiceClientOptions & {\n  registers?: {\n'
          + members.map(({ name, index, kind }) => '    ' + name + '?: ' + (kind === 'adapter' ? 'AdapterOptions' : 'RegisterOptions<Profile' + index + '>')).join('\n')
          + '\n  }\n  token: () => string | Promise<string>\n}',
      ]
  const memberResolvers = [
    ...(bregMembers.length ? [
      'function registerMembers(transport: Transport, options: ' + (adapterMembers.length ? 'PageClientOptions | ServerClientOptions' : 'ServiceClientOptions') + ') {',
      '  return {',
      ...bregMembers.map(({ name, index }) => {
        const memberOptions = 'options.registers?.' + name
        const scopedOptions = hasProfileShorthand
          ? '{ ...' + memberOptions + ', profile: ' + memberOptions + '?.profile ?? options.profile }'
          : memberOptions
        return '    ' + name + ': member' + index + '(transport, ' + scopedOptions + '),'
      }),
      '  }',
      '}',
      '',
    ] : []),
    ...(adapterMembers.length ? [
      'function serverRegisterMembers(transport: Transport, options: ServerClientOptions) {',
      '  return {',
      ...adapterMembers.map(({ name, index }) => '    ' + name + ': member' + index + '(transport, options.registers?.' + name + '),'),
      '  }',
      '}',
      '',
    ] : []),
  ]
  const pageClientType = bregMembers.length
    ? 'ReturnType<typeof registerMembers> & ReturnType<typeof pageProducts>'
    : 'ReturnType<typeof pageProducts>'
  const serverClientType = [
    ...(bregMembers.length ? ['ReturnType<typeof registerMembers>'] : []),
    ...(adapterMembers.length ? ['ReturnType<typeof serverRegisterMembers>'] : []),
    'ReturnType<typeof serverProducts>',
  ].join(' & ')
  const pageOptionsName = previewPage ? 'pageOptions' : 'options'
  const pageReturn = bregMembers.length
    ? '  return { ...registerMembers(transport, ' + pageOptionsName + '), ...pageProducts(transport) }'
    : '  return { ...pageProducts(transport) }'
  const serverReturn = '  return { ' + [
    ...(bregMembers.length ? ['...registerMembers(transport, options)'] : []),
    ...(adapterMembers.length ? ['...serverRegisterMembers(transport, options)'] : []),
    '...serverProducts(transport)',
  ].join(', ') + ' }'
  return [
    '// Generated by generate-service.ts. Do not edit.',
    generatedVersionComment,
    '// Registers: ' + members.map(member => member.name).join(', ') + '. Products: ' + (installed.length ? installed.join(', ') : 'none') + '.',
    "import { assertClientVersion, Transport, type ClientOptions } from '" + core + "'",
    ...registerImports,
    ...installed.map(product => 'import { Client as ' + productClients[product] + ' } from '
      + JSON.stringify(modules + product + extension)),
    ...(helpers.length ? ["import { " + helpers.join(', ') + " } from '" + tasks + "'"] : []),
    '',
    ...(typed.length ? [
      "export type { ProposalStatus, AttachmentView } from '" + tasks + "'",
      'export interface RegisterProposalActions {',
      ...typed.map(({ name, index }) => '  ' + name + ': Actions' + index),
      '}',
      ...typed.map(({ name, index }) =>
        'export type ' + proposalTypeName(name) + ' = Awaited<ReturnType<TypedProposalCommands<Actions'
          + index + '>["get"]>>'),
      ...(members.length === 1 ? [
        'export type ProposalActions = Actions0',
        'export type ProposalListRow = ' + proposalTypeName(members[0]!.name),
        'export type ProposalSlot<Action extends keyof ProposalActions = keyof ProposalActions> = ProposalActions[Action]["slot"]',
      ] : []),
      '',
    ] : []),
    ...optionTypes,
    '',
    ...(pageReviews ? [
      'function withReviews(casework: CaseworkClient) {',
      '  return Object.assign(casework, { reviews: caseworkCommands(casework) })',
      '}',
      '',
    ] : []),
    ...(pageEntry ? [
      'function pageProducts(transport: Transport) {',
      '  return {',
      ...fields(shared, true),
      '  }',
      '}',
      '',
    ] : []),
    ...(serverEntry ? [
      'function serverProducts(transport: Transport) {',
      '  return {',
      ...fields(shared),
      ...fields(server),
      '  }',
      '}',
      '',
    ] : []),
    ...memberFactories,
    ...memberResolvers,
    ...(pageEntry ? ['export type RegistryClient = ' + pageClientType] : []),
    ...(serverEntry ? ['export type RegistryServerClient = ' + serverClientType] : []),
    '',
    ...(pageEntry ? [
      '/**',
      ' * The client for a page. It sends no `Authorization`, sends cookies to the page\'s own origin',
      ' * only and sends `Registry-Client: page` on every call. Coordinator, OID4VCI and Messaging',
      ...(adapterMembers.length ? [' * are server-only products, and Adapter members are server-only.'] : [' * are server-only products.']),
      ' */',
      'export function createRegistryClient(options: PageClientOptions' + (previewPage ? ' = {}' : '') + '): RegistryClient {',
      "  if ('token' in options) throw new TypeError('A page client takes no token, so use createRegistryServerClient on a server.')",
      '  assertClientVersion(' + JSON.stringify(packageVersion) + ')',
      ...(previewPage ? [
        '  const pageOptions: ServiceClientOptions = { ...options, baseUrl: "/", registers: undefined }',
        '  const transport = new Transport({ ...pageOptions, profile: undefined })',
        pageReturn,
      ] : [
        '  const transport = new Transport({ ...options, profile: undefined })',
        pageReturn,
      ]),
      '}',
      '',
    ] : []),
    ...(serverEntry ? [
      '/**',
      ' * The client for a function, a script or a back end. It requires a token, omits cookies, does',
      ' * not send `Registry-Client` and offers every installed product. It refuses to construct in',
      ' * a page.',
      ' */',
      'export function createRegistryServerClient(options: ServerClientOptions): RegistryServerClient {',
      "  if (typeof globalThis.document !== 'undefined') {",
      "    throw new TypeError('A server client cannot run in a page, so use createRegistryClient in a page.')",
      '  }',
      "  if (typeof options.token !== 'function') throw new TypeError('A server client needs a token function.')",
      '  assertClientVersion(' + JSON.stringify(packageVersion) + ')',
      '  const transport = new Transport({ ...options, profile: undefined })',
      serverReturn,
      '}',
      '',
    ] : []),
  ].join('\n')
}

export function generateServiceFile(
  description: ServiceDescription, output: string, check: boolean, settings: ServiceSettings = {},
): void {
  const result = generateService(description, settings)
  if (check) checkOutput(result, readFileSync(output, 'utf8'), output)
  else writeFileSync(output, result)
}

export function generatePreviewRoutes(functions: readonly string[]): string {
  return [
    '// Generated by generate-service.ts. Do not edit.',
    generatedVersionComment,
    'export const functionPaths = Object.freeze({',
    ...functions.map(id => '  ' + JSON.stringify(id) + ': ' + JSON.stringify('/api/functions/' + id) + ','),
    '} as const)',
    '',
  ].join('\n')
}

/** A Casework review route: its method and path template. */
export interface ReviewRoute {
  method: string
  path: string
}

export interface PreviewBindingSettings {
  /** The products the server client installs besides the register: `casework`, `coordinator` or both. */
  products?: readonly string[]
  /**
   * The Casework review routes the session service's sender sends for a person. Required with
   * `casework`: the binding queues these calls within the person's sender limit.
   */
  reviewRoutes?: readonly ReviewRoute[]
}

// A path template as an anchored pattern: each `{name}` stands for one segment.
function routePattern(path: string): string {
  if (!/^\/[A-Za-z0-9/{}_-]+$/u.test(path)) throw new Error('Invalid review route ' + path)
  return '^' + path.replace(/\{[A-Za-z0-9_]+\}/gu, '[^/]+') + '$'
}

export function generatePreviewFunctionBinding(productId: string, member: string, settings: PreviewBindingSettings = {}): string {
  const key = JSON.stringify(member)
  const products = [...(settings.products ?? [])]
  if (products.some(product => product !== 'casework' && product !== 'coordinator')
    || new Set(products).size !== products.length) {
    throw new Error('A preview function binding takes only the casework and coordinator products.')
  }
  const casework = products.includes('casework')
  const reviewRoutes = settings.reviewRoutes ?? []
  if (casework && reviewRoutes.length === 0) throw new Error('A Casework function binding needs the review routes.')
  const kinds = ['breg', ...products]
  return [
    'import { functionCallHeaders } from ' + JSON.stringify(packageName + '/core'),
    '',
    'export type FunctionCallerKind = "page" | "coordinator" | "webhook" | "machine"',
    'export type FunctionProductKind = "breg" | "casework" | "coordinator"',
    '/** One product a function declares, on the gateway\'s internal listener. */',
    'export type PreparedFunctionProduct = { readonly id: string; readonly kind: FunctionProductKind; readonly baseUrl: string }',
    '/** What the run prepares for one function: its name, the products it declares and its own secrets. */',
    'export type PreparedFunction = {',
    '  readonly name: string',
    '  readonly products: readonly PreparedFunctionProduct[]',
    '  readonly secrets: Readonly<Record<string, string>>',
    '}',
    '/** The call a handler serves. */',
    'export type FunctionContext = {',
    '  readonly name: string',
    '  readonly caller: FunctionCallerKind',
    '  /** The person\'s subject on a page call, or the principal\'s ID for another caller, when the gateway names one. */',
    '  readonly principal: string | null',
    '  readonly callId: string',
    '  /** This function\'s own secrets, and no other function\'s. */',
    '  readonly secrets: Readonly<Record<string, string>>',
    '}',
    '/** One client per product the server client offers. A product the function does not declare throws on use. */',
    'export type FunctionClients = RegistryServerClient',
    'type FunctionHandler = (request: Request, clients: FunctionClients, context: FunctionContext) => Response | Promise<Response>',
    '',
    'const callerKinds: readonly string[] = ["page", "coordinator", "webhook", "machine"]',
    'const installedKinds: readonly string[] = ' + JSON.stringify(kinds),
    '// An opaque bearer value (RFC 6750) and a bounded call ID.',
    'const passPattern = /^[A-Za-z0-9._~+/-]{1,512}=*$/u',
    'const callIdPattern = /^[A-Za-z0-9._:-]{1,128}$/u',
    '// The handler never sees a credential, nor the call\'s own headers, which reach it in `context`.',
    'const hiddenHeaders = ["authorization", "cookie", "proxy-authorization", ...Object.values(functionCallHeaders)]',
    '',
    'class CoordinatorRegistryAuthorityDenied extends Error {}',
    '',
    '// Refuse at the entry to the transport, including calls that bypass token lookup.',
    'class PreviewDeniedTransport extends Transport {',
    '  override register(): Transport { return this }',
    '  override async call(): Promise<never> {',
    '    throw new CoordinatorRegistryAuthorityDenied("Coordinator calls carry no registry authority.")',
    '  }',
    '}',
    '',
    ...(casework ? [
      '// A Casework review call is sent by the session service\'s sender, which counts it in the person\'s',
      '// sender limit. Each function call queues its own review calls, a few in flight at a time, and sends',
      '// one again after Retry-After when the sender answers busy, as nothing was sent on.',
      'const reviewCallsInFlight = 6',
      'const reviewRoutes: ReadonlyArray<readonly [string, RegExp]> = [',
      ...reviewRoutes.map(route => '  [' + JSON.stringify(route.method) + ', new RegExp(' + JSON.stringify(routePattern(route.path)) + ', "u")],'),
      ']',
      '',
      'function pause(ms: number, signal: AbortSignal | null | undefined): Promise<void> {',
      '  return new Promise((resolve, reject) => {',
      '    if (signal?.aborted) { reject(signal.reason); return }',
      '    const onAbort = () => { clearTimeout(timer); reject(signal?.reason) }',
      '    const timer = setTimeout(() => { signal?.removeEventListener("abort", onAbort); resolve() }, ms)',
      '    signal?.addEventListener("abort", onAbort, { once: true })',
      '  })',
      '}',
      '',
      '// The wait the sender asks for when it answers busy, or undefined for any other answer.',
      'async function busyWait(response: Response): Promise<number | undefined> {',
      '  if (response.status !== 503 || response.headers.get("registry-session-answer") !== "1") return undefined',
      '  let problem: unknown',
      '  try {',
      '    problem = await response.clone().json()',
      '  } catch {',
      '    return undefined',
      '  }',
      '  if (typeof problem !== "object" || problem === null || (problem as { code?: unknown }).code !== "session.busy") return undefined',
      '  await response.body?.cancel()',
      '  const seconds = Number(response.headers.get("retry-after") ?? "1")',
      '  return (Number.isSafeInteger(seconds) && seconds >= 0 ? seconds : 1) * 1000',
      '}',
      '',
      'function reviewQueue(baseUrl: string): typeof fetch {',
      '  const basePath = new URL(baseUrl).pathname.replace(/\\/$/u, "")',
      '  let inFlight = 0',
      '  const waiting: Array<() => void> = []',
      '  const acquire = (signal: AbortSignal | null | undefined) => new Promise<void>((resolve, reject) => {',
      '    if (signal?.aborted) { reject(signal.reason); return }',
      '    if (inFlight < reviewCallsInFlight) { inFlight += 1; resolve(); return }',
      '    const onAbort = () => { waiting.splice(waiting.indexOf(start), 1); reject(signal?.reason) }',
      '    const start = () => { signal?.removeEventListener("abort", onAbort); inFlight += 1; resolve() }',
      '    signal?.addEventListener("abort", onAbort, { once: true })',
      '    waiting.push(start)',
      '  })',
      '  const release = () => { inFlight -= 1; waiting.shift()?.() }',
      '  const queued = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {',
      '    const url = new URL(input instanceof Request ? input.url : String(input))',
      '    const method = (init?.method ?? "GET").toUpperCase()',
      '    const path = url.pathname.startsWith(basePath + "/") ? url.pathname.slice(basePath.length) : undefined',
      '    if (path === undefined || !reviewRoutes.some(([routeMethod, pattern]) => routeMethod === method && pattern.test(path))) {',
      '      return globalThis.fetch(input, init)',
      '    }',
      '    await acquire(init?.signal)',
      '    try {',
      '      for (;;) {',
      '        const response = await globalThis.fetch(input, init)',
      '        const wait = await busyWait(response)',
      '        if (wait === undefined) return response',
      '        await pause(wait, init?.signal)',
      '      }',
      '    } finally {',
      '      release()',
      '    }',
      '  }',
      '  return queued as typeof fetch',
      '}',
      '',
    ] : []),
    'function attach<K extends keyof FunctionClients>(',
    '  clients: FunctionClients, field: K, kind: FunctionProductKind, product: PreparedFunctionProduct | undefined,',
    '  create: (product: PreparedFunctionProduct) => FunctionClients[K],',
    ') {',
    '  Object.defineProperty(clients, field, product === undefined',
    '    ? { enumerable: true, get() { throw new TypeError("This function does not declare the " + kind + " product.") } }',
    '    : { enumerable: true, value: create(product) })',
    '}',
    '',
    'export const defineFunction = (handle: FunctionHandler) => ({ name, products, secrets }: PreparedFunction) => {',
    '  const bregProduct = ' + JSON.stringify(productId),
    '  const declared = new Map<FunctionProductKind, PreparedFunctionProduct>()',
    '  for (const product of products) {',
    '    if (!installedKinds.includes(product.kind)) {',
    '      throw new Error("The generated client has no " + product.kind + " client. Generate it with that product.")',
    '    }',
    '    if (product.kind === "breg" && product.id !== bregProduct) {',
    '      throw new Error("The generated client serves the BReg product " + bregProduct + ", not " + product.id + ".")',
    '    }',
    '    if (declared.has(product.kind)) throw new Error("A function declares one " + product.kind + " product.")',
    '    declared.set(product.kind, product)',
    '  }',
    '  const ownSecrets = Object.freeze({ ...secrets })',
    '  // Every client of one call sends that call\'s pass. Without a pass, every client refuses.',
    '  const clientsFor = (pass: string | undefined): FunctionClients => {',
    '    const transport = (product: PreparedFunctionProduct, options: { fetch?: typeof fetch } = {}) => pass === undefined',
    '      ? new PreviewDeniedTransport({ baseUrl: product.baseUrl })',
    '      : new Transport({ baseUrl: product.baseUrl, token: () => pass, ...options })',
    '    const clients = {} as FunctionClients',
    '    attach(clients, ' + key + ', "breg", declared.get("breg"), product =>',
    '      registerMembers(transport(product), { baseUrl: product.baseUrl })[' + key + '])',
    ...(casework ? [
      '    attach(clients, "casework", "casework", declared.get("casework"), product =>',
      '      serverProducts(transport(product, { fetch: reviewQueue(product.baseUrl) })).casework)',
    ] : []),
    ...(products.includes('coordinator') ? [
      '    attach(clients, "coordinator", "coordinator", declared.get("coordinator"), product =>',
      '      serverProducts(transport(product)).coordinator)',
    ] : []),
    '    return clients',
    '  }',
    '  const denied = clientsFor(undefined)',
    '  return async (request: Request): Promise<Response> => {',
    '    const caller = request.headers.get(functionCallHeaders.caller) ?? ""',
    '    const callId = request.headers.get(functionCallHeaders.id) ?? ""',
    '    const pass = request.headers.get(functionCallHeaders.pass) ?? ""',
    '    const withPass = passPattern.test(pass)',
    '    // A Coordinator call through the function host has no pass. Any other caller needs one.',
    '    if (!callerKinds.includes(caller) || !callIdPattern.test(callId) || (caller !== "coordinator" && !withPass)) {',
    '      return Response.json({ message: "Sign in to continue." }, {',
    '        status: 401, headers: { "Cache-Control": "no-store" },',
    '      })',
    '    }',
    '    const context: FunctionContext = Object.freeze({',
    '      name, caller: caller as FunctionCallerKind, principal: request.headers.get(functionCallHeaders.principal),',
    '      callId, secrets: ownSecrets,',
    '    })',
    '    // The clients carry the pass, so the handler gets a copy without it or any credential.',
    '    // A fresh native request also leaves out a host\'s own request object and its raw headers.',
    '    const headers = new Headers(request.headers)',
    '    for (const header of hiddenHeaders) headers.delete(header)',
    '    const copy = new Request(request.url, {',
    '      method: request.method, headers, body: request.body, duplex: "half", signal: request.signal,',
    '    } as RequestInit)',
    '    try {',
    '      return await handle(copy, withPass ? clientsFor(pass) : denied, context)',
    '    } catch (error) {',
    '      if (withPass || !(error instanceof CoordinatorRegistryAuthorityDenied)) throw error',
    '      return Response.json({ code: "preview.coordinator-registry-authority-denied" }, {',
    '        status: 403, headers: { "Cache-Control": "no-store" },',
    '      })',
    '    }',
    '  }',
    '}',
    '',
  ].join('\n')
}

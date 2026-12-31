import { readFileSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import type { HostConnection } from './functions/index.ts'
import { collectionName } from './functions/store.ts'
import { checkOutput, serverOnly } from './generate.ts'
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
  /** The client members of several Casework projects. A single project is the `casework` product. */
  caseworkProjects?: readonly string[]
}

export interface ServiceSettings {
  /** Import path of core.ts from the generated file. */
  coreImport?: string
  /** Import path prefix of the generated product modules from the generated file. */
  modulesImport?: string
  /** Import path of the task helpers (`tasks/index.ts`) from the generated file. */
  tasksImport?: string
  /** The generated module, supplied in memory for declaration generation or read from its file. */
  registers?: Readonly<Record<string, { source?: string; sourceText?: string; import?: string; routePrefix?: string }>>
  /** Suffix of generated product imports. */
  modulesExtension?: string
  /** A preview publishes its caller binding in a separate, server-only module. */
  entry?: 'preview-page' | 'preview-server'
}

// Canonical order. The page entry offers every product except the ones listed in `serverOnly`.
const productClients = {
  casework: 'CaseworkClient',
  documents: 'DocumentsClient',
  evidence: 'EvidenceClient',
  'evidence-oid4vci': 'Oid4vciClient',
  notifications: 'NotificationsClient',
  'document-generation': 'DocumentGenerationClient',
  booking: 'BookingClient',
  flow: 'FlowClient',
} as const

function proposalStartRows(source: string): string[] {
  return source.match(/^ {2}"actions\.[^"]+\.start": .*$/gmu) ?? []
}

export function hasProposalOperations(source: string): boolean {
  return proposalStartRows(source).length > 0 || /^ {2}"proposals\.get": /mu.test(source)
}

function proposalProfiles(rows: readonly string[]): string[] {
  const profiles = new Set<string>()
  for (const row of rows) {
    const type = /"accessProfile"\??: ([^;}]+)/u.exec(row)?.[1]
    for (const literal of type?.match(/"(?:[^"\\]|\\.)*"/gu) ?? []) profiles.add(JSON.parse(literal))
  }
  return [...profiles]
}

function registerDetails(member: string, { register, kind, authorProfiles: authors }: Required<RegisterDescription>, source: () => string, requireAuthors: boolean) {
  if (kind === 'adapter') {
    if (!/^adapter-[a-z0-9]+(-[a-z0-9]+)*$/u.test(register)) {
      throw new Error('Invalid Adapter module ' + register)
    }
    if (authors.length > 0) {
      throw new Error('Adapter member ' + member + ' does not support authorProfiles.')
    }
    return { hasTypedProposals: false, proposalReaders: [] }
  }
  if (!/^breg-[a-z0-9]+(-[a-z0-9]+)*$/u.test(register)) {
    throw new Error('Invalid BReg register module ' + register)
  }
  const registerText = source()
  // The operations table declares the profiles for each start, independently of Proposal reads.
  const startRows = proposalStartRows(registerText)
  const hasProposals = hasProposalOperations(registerText)
  if (hasProposals && authors.length === 0 && requireAuthors) {
    throw new Error('The register ' + member + ' has Proposals, so the service description needs authorProfiles.')
  }
  const granted = proposalProfiles(startRows)
  for (const author of authors) {
    if (!granted.includes(author)) {
      throw new Error('The authorProfile ' + JSON.stringify(author) + ' cannot start Proposals in ' + member
        + '. Profiles granted Proposal start: ' + (granted.sort().join(', ') || 'none') + '.')
    }
  }
  if (new Set(authors).size !== authors.length) throw new Error('List each author profile for ' + member + ' only once.')
  const proposalReaders = !requireAuthors && authors.length === 0
    ? proposalProfiles(registerText.match(/^ {2}"proposals\.(?:get|list)": .*$/gmu) ?? [])
    : []
  return { hasTypedProposals: registerText.includes('export interface ProposalActions {'), proposalReaders }
}

function productField(product: string): string {
  if (product === 'evidence-oid4vci') return 'oid4vci'
  if (product === 'document-generation') return 'documentGeneration'
  return product
}

export function checkRegisterMember(name: string): void {
  const product = Object.keys(productClients).find(id => id === name || productField(id) === name)
  if (product) {
    throw new Error('Register member ' + name + ' clashes with product ' + product + '. Choose another member name.')
  }
  if (Object.hasOwn(Object.prototype, name) || name === 'then') throw new Error('Register member name clashes with ' + name)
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
  const caseworkProjects = [...(description.caseworkProjects ?? [])]
  if (caseworkProjects.length > 0) {
    if (caseworkProjects.length === 1 || products.includes('casework')) {
      throw new Error('Name each of several Casework projects, or use the casework product for a single project.')
    }
    if (settings.entry !== undefined) throw new Error('A preview reaches one Casework project.')
    for (const member of caseworkProjects) {
      checkRegisterMember(member)
      if (caseworkProjects.indexOf(member) !== caseworkProjects.lastIndexOf(member) || Object.hasOwn(registers, member)) {
        throw new Error('Client member ' + member + ' is named twice.')
      }
    }
  }
  const registerSettings = settings.registers
  const memberEntries = Object.entries(registers).map(([name, { register, kind, authorProfiles }], index) => ({
    name, register, kind: kind ?? 'breg', index, authorProfiles: [...(authorProfiles ?? [])],
    setting: Object.hasOwn(registerSettings ?? {}, name) ? { ...registerSettings?.[name] } : undefined,
  }))
  // A standalone Casework preview keeps its client on the function host.
  if (memberEntries.length === 0) {
    if ((!previewPage && settings.entry !== 'preview-server') || products.length !== 1 || products[0] !== 'casework') {
      throw new Error('Declare at least one register member.')
    }
    if (previewPage) {
      return [
        '// Generated by generate-service.ts. Do not edit.',
        generatedVersionComment,
        "export { functions, functionPaths } from './routes.js'",
        '',
      ].join('\n')
    }
  }
  const installed = known.filter(product => products.includes(product)) as Array<keyof typeof productClients>
  const shared = installed.filter(product => !serverOnly.includes(product))
  const server = installed.filter(product => serverOnly.includes(product))
  const members = memberEntries.map(member => {
    checkRegisterMember(member.name)
    const source = () => member.setting?.sourceText ?? readFileSync(member.setting?.source ??
      fileURLToPath(new URL('./generated/' + member.register + '.ts', import.meta.url)), 'utf8')
    // Preview authors come from browser routes. A service function can file independently.
    return { ...member, ...registerDetails(member.name, member, source, settings.entry === undefined) }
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
  const hasProposalHelpers = members.some(member => member.authorProfiles.length > 0 || member.proposalReaders.length > 0)
  const core = settings.coreImport ?? packageName + '/core'
  const modules = settings.modulesImport ?? packageName + '/products/'
  const tasks = settings.tasksImport ?? packageName + '/tasks'
  const extension = settings.modulesExtension ?? ''
  const registerImports = members.map(({ register, index, setting, kind, hasTypedProposals }) =>
    'import { Client as Register' + index
    + (kind === 'breg' ? ', type AccessProfile as Profile' + index : '')
    + (hasTypedProposals ? ', type ProposalActions as Actions' + index : '') + ' } from '
    + JSON.stringify(setting?.import ?? modules + register + extension))
  const memberFactories = members.flatMap(({ name, index, setting, kind, authorProfiles: authors, hasTypedProposals, proposalReaders }) => {
    if (kind === 'adapter') {
      return [
        'function member' + index + '(transport: Transport, options?: AdapterOptions) {',
        '  return new Register' + index + '(transport.register(options?.routePrefix ?? '
          + JSON.stringify(setting?.routePrefix ?? '') + '))',
        '}',
        '',
      ]
    }
    const canStart = authors.length > 0
    const profiles = canStart ? authors : proposalReaders
    const profileType = canStart ? 'AuthorProfile' : 'ProposalReader'
    const role = canStart ? 'author' : 'reader'
    const commandType = hasTypedProposals ? ' as TypedProposalCommands<Actions' + index + '>' : ''
    // Keep the standalone page binding independent of server-only metadata.
    const scope = 'transport.register(options?.routePrefix ?? '
      + JSON.stringify(setting?.routePrefix ?? '') + ', options?.profile)'
    const result = (register: string) => '  return ' + (previewPage ? register
      : '{ ' + (register === 'register' ? register : 'register: ' + register) + ', scoped }')
    return [
      'function member' + index + '(transport: Transport, options?: RegisterOptions<Profile' + index + '>) {',
      ...(previewPage ? [] : ['  const scoped = ' + scope]),
      '  const register = new Register' + index + '(' + (previewPage ? scope : 'scoped') + ')',
      ...(profiles.length === 0 ? [result('register')] : [
        '  type ' + profileType + ' = ' + profiles.map(profile => JSON.stringify(profile)).join(' | '),
        '  const allowedProfiles: readonly ' + profileType + '[] = ' + JSON.stringify(profiles),
        ...(canStart ? [
          '  const commandsFor = (accessProfile: AuthorProfile) => proposalCommands(register, { accessProfile })' + commandType,
        ] : [
          // Keep the return type nameable in a declaration-only preview. Inferred
          // object rest would expose private option types from the tasks module.
          '  function commandsFor(accessProfile: ProposalReader): Omit<'
            + (hasTypedProposals ? 'TypedProposalCommands<Actions' + index + '>' : 'ReturnType<typeof proposalCommands>')
            + ', "start"> {',
          '    const { start: _start, ...commands } = proposalCommands(register, { accessProfile })' + commandType,
          '    return commands',
          '  }',
        ]),
        '  const commands = new Map<' + profileType + ', ReturnType<typeof commandsFor>>()',
        '  function proposalsAs(profile: ' + profileType + ') {',
        '    if (!allowedProfiles.includes(profile)) throw new TypeError("Choose a declared Proposal ' + role + ' profile for ' + name + '.")',
        '    let proposals = commands.get(profile)',
        '    if (proposals === undefined) {',
        '      proposals = commandsFor(profile)',
        '      commands.set(profile, proposals)',
        '    }',
        '    return proposals',
        '  }',
        canStart
          ? result('Object.assign(register, { proposals: proposalsAs(' + JSON.stringify(authors[0]) + '), proposalsAs })')
          : result('Object.assign(register, { proposalsAs })'),
      ]),
      '}',
      '',
    ]
  })
  // A page offers the review task commands on Casework. A server client calls Casework directly.
  const pageReviews = pageEntry && (installed.includes('casework') || caseworkProjects.length > 0)
  const helpers = [...(serverEntry && bregMembers.length ? ['withRegistryMetadata'] : []),
    ...(hasProposalHelpers ? ['proposalCommands'] : []), ...(typed.length ? ['type TypedProposalCommands'] : []),
    ...(installed.includes('documents') ? ['documentCommands'] : []), ...(pageReviews ? ['caseworkCommands'] : [])]
  const fields = (list: readonly (keyof typeof productClients)[], page = false) =>
    list.map(product => {
      const client = 'new ' + (page && product === 'flow' ? 'FlowPageClient' : productClients[product]) + '(transport)'
      const value = product === 'documents' ? 'documentCommands(' + client + ')'
        : product === 'casework' && page ? 'withReviews(' + client + ')' : client
      return '    ' + productField(product) + ': ' + value + ','
    })
  // Every Casework project answers on its own path, so a call never falls back to another project's.
  const caseworkOptions = caseworkProjects.length ? ' & { caseworkProjects: CaseworkProjects }' : ''
  const optionTypes = adapterMembers.length === 0
    ? [
        'type RegisterOptions<Profile> = { routePrefix?: string; profile?: Profile }',
        'type ServiceClientOptions = Omit<ClientOptions, "token" | "profile"> & {',
        ...(hasProfileShorthand ? ['  profile?: Profile0'] : []),
        '  registers?: {',
        ...members.map(({ name, index }) => '    ' + name + '?: RegisterOptions<Profile' + index + '>'),
        '  }',
        '}' + caseworkOptions,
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
        'type ServiceClientOptions = Omit<ClientOptions, "token" | "profile">' + (hasProfileShorthand ? ' & { profile?: Profile' + bregMembers[0]!.index + ' }' : '') + caseworkOptions,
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
  const bregResolvers = (server: boolean) => [
    'function ' + (server ? 'serverBregMembers' : 'registerMembers') + '(transport: Transport, options: '
      + (adapterMembers.length ? 'PageClientOptions | ServerClientOptions' : 'ServiceClientOptions') + ') {',
    '  return {',
    ...bregMembers.map(({ name, index }) => {
      const memberOptions = 'options.registers?.' + name
      const scopedOptions = hasProfileShorthand
        ? '{ ...' + memberOptions + ', profile: ' + memberOptions + '?.profile ?? options.profile }'
        : memberOptions
      const member = 'member' + index + '(transport, ' + scopedOptions + ')'
      const client = server ? 'withRegistryMetadata(' + member + ', Register' + index + '.registryMetadataProblems)'
        : previewPage ? member : member + '.register'
      return '    ' + name + ': ' + client + ','
    }),
    '  }',
    '}',
    '',
  ]
  const memberResolvers = [
    ...(pageEntry && bregMembers.length ? bregResolvers(false) : []),
    ...(serverEntry && bregMembers.length ? bregResolvers(true) : []),
    ...(adapterMembers.length ? [
      'function serverRegisterMembers(transport: Transport, options: ServerClientOptions) {',
      '  return {',
      ...adapterMembers.map(({ name, index }) => '    ' + name + ': member' + index + '(transport, options.registers?.' + name + '),'),
      '  }',
      '}',
      '',
    ] : []),
  ]
  const pageClientType = (bregMembers.length
    ? 'ReturnType<typeof registerMembers> & ReturnType<typeof pageProducts>'
    : 'ReturnType<typeof pageProducts>') + (caseworkProjects.length ? ' & ReturnType<typeof pageCaseworkProjects>' : '')
  const serverClientType = [
    ...(bregMembers.length ? ['ReturnType<typeof serverBregMembers>'] : []),
    ...(adapterMembers.length ? ['ReturnType<typeof serverRegisterMembers>'] : []),
    'ReturnType<typeof serverProducts>',
    ...(caseworkProjects.length ? ['ReturnType<typeof serverCaseworkProjects>'] : []),
  ].join(' & ')
  const pageOptionsName = previewPage ? 'pageOptions' : 'options'
  const caseworkReturn = (page: boolean) => caseworkProjects.length
    ? ', ...' + (page ? 'page' : 'server') + 'CaseworkProjects(transport, options.caseworkProjects)' : ''
  const pageReturn = (bregMembers.length
    ? '  return { ...registerMembers(transport, ' + pageOptionsName + '), ...pageProducts(transport)'
    : '  return { ...pageProducts(transport)') + caseworkReturn(true) + ' }'
  const serverReturn = '  return { ' + [
    ...(bregMembers.length ? ['...serverBregMembers(transport, options)'] : []),
    ...(adapterMembers.length ? ['...serverRegisterMembers(transport, options)'] : []),
    '...serverProducts(transport)',
  ].join(', ') + caseworkReturn(false) + ' }'
  return [
    '// Generated by generate-service.ts. Do not edit.',
    generatedVersionComment,
    '// Registers: ' + (members.map(member => member.name).join(', ') || 'none') + '. Products: ' + (installed.length ? installed.join(', ') : 'none') + '.'
      + (caseworkProjects.length ? ' Casework projects: ' + caseworkProjects.join(', ') + '.' : ''),
    "import { assertClientVersion, Transport, type ClientOptions } from '" + core + "'",
    ...registerImports,
    ...(serverEntry ? installed : shared).map(product => {
      const imports = product === 'flow' && pageEntry
        ? (serverEntry ? 'Client as FlowClient, ' : '') + 'PageClient as FlowPageClient'
        : 'Client as ' + productClients[product]
      return 'import { ' + imports + ' } from ' + JSON.stringify(modules + product + extension)
    }),
    ...(caseworkProjects.length ? ['import { Client as CaseworkClient } from ' + JSON.stringify(modules + 'casework' + extension)] : []),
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
    ...(caseworkProjects.length ? [
      '/** The path of each Casework project below the base URL, such as `/casework/<project>`. */',
      'export type CaseworkProjects = {',
      ...caseworkProjects.map(member => '  ' + member + ': { routePrefix: string }'),
      '}',
      '',
      'function serverCaseworkProjects(transport: Transport, projects: CaseworkProjects) {',
      '  const taken = new Set<string>()',
      '  const client = (member: keyof CaseworkProjects) => {',
      "    const routePrefix = projects?.[member]?.routePrefix",
      "    if (!routePrefix) throw new TypeError('Set caseworkProjects.' + member + '.routePrefix to the path of that Casework project.')",
      "    const path = routePrefix.replace(/\\/$/u, '')",
      "    if (taken.has(path)) throw new TypeError('Each Casework project needs its own routePrefix.')",
      '    taken.add(path)',
      '    return new CaseworkClient(transport.register(routePrefix))',
      '  }',
      '  return {',
      ...caseworkProjects.map(member => '    ' + member + ': client(' + JSON.stringify(member) + '),'),
      '  }',
      '}',
      '',
      'function pageCaseworkProjects(transport: Transport, projects: CaseworkProjects) {',
      '  const clients = serverCaseworkProjects(transport, projects)',
      '  return {',
      ...caseworkProjects.map(member => '    ' + member + ': withReviews(clients.' + member + '),'),
      '  }',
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
      ' * only and sends `Registry-Client: page` on every call. OID4VCI, Notifications and Document Generation',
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
      "  if ((globalThis as { document?: unknown }).document !== undefined) {",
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
    'import { createFunctionInvoker } from ' + JSON.stringify(packageName + '/core'),
    '',
    'export const functionPaths = Object.freeze({',
    ...functions.map(id => '  ' + JSON.stringify(id) + ': ' + JSON.stringify('/api/functions/' + id) + ','),
    '} as const)',
    '',
    '/** Calls the service\'s functions from its page, as the person signed in on it. */',
    'export const functions = createFunctionInvoker(functionPaths)',
    '',
  ].join('\n')
}

/** One function the preview binding serves. */
export interface PreviewFunction {
  /** Whether a person's page calls the function. Only such a function acts as its caller. */
  page: boolean
  /** Visitors may call it without signing in. */
  public?: boolean
  /** The products the function acts on as its caller: each product reference, with its kind. */
  products: Readonly<Record<string, string>>
  /** Products the function reaches under its declared service identity. */
  serviceProducts?: Readonly<Record<string, string>>
  secrets?: readonly string[]
  /** The function's connections, as named and typed in the functions manifest. */
  connections?: readonly { readonly name: string; readonly kind: HostConnection['kind'] }[]
  /** The store collections the function lists, by name. */
  store?: readonly string[]
}

export interface PreviewBindingSettings {
  /** The register clients installed by the server, keyed by authored reference. */
  registers: Readonly<Record<string, { member: string; kind: 'breg' | 'adapter' }>>
  /** The products the server client installs besides the registers. */
  products?: readonly string[]
  /** The functions the binding serves, by name. */
  functions?: Readonly<Record<string, PreviewFunction>>
}

const functionIdPattern = /^[a-z][a-z0-9_-]{0,63}$/u
const connectionNamePattern = /^[a-z][a-z0-9-]{0,29}$/u

// The part of the function binding that is the same for every service. The generator puts the
// service's own tables and product clients in front of it.
const functionBindingRuntime = String.raw`
/** The person who called, as the platform names them from what it verified, never from a credential. */
export type FunctionPerson = {
  readonly subject: string
  readonly issuer: string
  readonly signInKind: string
  /** The sign-in claims the platform keeps for the person. */
  readonly claims: Readonly<Record<string, unknown>>
}
type FutureCallerVia = string & Record<never, never>
/** Who called the function. */
export type Caller =
  | { readonly kind: "person"; readonly via: "page" | FutureCallerVia; readonly person: FunctionPerson }
  | { readonly kind: "service"; readonly via: "machine" | "webhook" | FutureCallerVia;
      readonly role: string | null; readonly clientId: string }
  | { readonly kind: "public"; readonly via: "public" }
export type FunctionLog = (message: string) => void
type CallContext = {
  /** Who called. */
  readonly caller: Caller
  /**
   * The party the person chose for this one call, or null when they act in their own name. Nobody
   * has checked that the person may act for it. A product called with asService does not learn the
   * party unless the function says so. Throws function.party-unknown when the platform did not say,
   * and for a call that is not a person's page call.
   */
  chosenParty(): ChosenParty | null
  /** This function's own secrets, and no other function's. */
  readonly secrets: Readonly<Record<string, string>>
  /** Connection values supplied by the host for the names this function declares. */
  readonly connections: Readonly<Record<string, PostgresConnection | TcpConnection>>
  /** The service's store collections this function lists. A function lists a collection to share it. */
  readonly store: Readonly<Record<string, StoreCollection>>
  /** Aborts shortly before the deadline. Every product call the clients make stops then too. */
  readonly signal: AbortSignal
  /** The next deadline. For a declared stream this changes from first byte to total. */
  readonly deadline: Date
  /** The milliseconds left before the deadline, never negative. */
  timeLeft(): number
  /** Derive a stable key for one write from the caller's key and your own label and parts. */
  idempotencyKey(label: string, ...parts: Array<string | number>): string
  /** Work that goes on after the answer, until it settles or the deadline passes. */
  afterResponse(work: Promise<unknown>): void
  /** The call's ID: 32 lower-case hex, also its trace ID. */
  readonly callId: string
  /** Each writes every line of a message to the host's log, with the function's name and the call ID. */
  readonly log: { readonly debug: FunctionLog; readonly info: FunctionLog; readonly warn: FunctionLog; readonly error: FunctionLog }
  /** The path the function serves: /api/functions/<name>. */
  readonly basePath: string
  /** The first 12 characters of the bundle digest, or empty when the host names none. */
  readonly version: string
  /** The verified delivery of a webhook call. Its event, not the provider's own headers, keys the call. */
  readonly webhook?: { readonly eventId: string; readonly receivedAt: Date; readonly delivery: "inline" }
}
/**
 * What a handler gets beside the request. A function a person's page calls also gets
 * asCaller: one client per product it declares, acting as the person who called.
 */
export type FunctionContext<N extends FunctionName> = Omit<CallContext, "secrets" | "connections" | "store" | "caller">
  & { readonly caller: Declared<N>["public"] extends true
    ? Extract<Caller, { kind: "public" }> : Exclude<Caller, { kind: "public" }> }
  & (Declared<N>["page"] extends true ? { readonly asCaller: CallerClients<N> } : Record<never, never>)
  & (keyof Declared<N>["serviceProducts"] extends never ? Record<never, never> : { readonly asService: ServiceClients<N> })
  & { readonly secrets: Readonly<Record<Declared<N>["secrets"][number], string>> }
  & { readonly connections: {
    readonly [C in Declared<N>["connections"][number] as C["name"]]: C["kind"] extends "postgres" ? PostgresConnection : TcpConnection
  } }
  & { readonly store: { readonly [C in Declared<N>["store"][number]]: StoreCollection } }

type ServiceFunctionContexts = { [N in FunctionName]: FunctionContext<N> }
declare module "@registrystack/client/functions" {
  interface FunctionContexts extends ServiceFunctionContexts {}
}

type Handler = (request: Request, ctx: CallContext & { readonly asCaller?: unknown }) => Response | Promise<Response>
type Door = { readonly base: string; readonly fetch: typeof fetch }

const callIdPattern = /^[0-9a-f]{32}$/u
const passPattern = /^rsp1_[a-z2-7]{8}_[A-Za-z0-9_-]{43}$/u
const timeLeftPattern = /^[0-9]{1,7}$/u
const problemType = "https://id.registrystack.org/problems/registry-platform/function/"
const sessionProblemType = "https://id.registrystack.org/problems/registry-platform/session/"
// The connection's own headers, which never pass a hop.
const hopByHop: readonly string[] = ["connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
  "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"]
const node = (globalThis as { process?: { getBuiltinModule?: (id: string) => unknown } }).process
const utf8 = new TextDecoder("utf-8", { fatal: true })
const isFact = (value: unknown): value is string => typeof value === "string" && value.length >= 1 && value.length <= 1024
  && !/[\u0000-\u001f\u007f-\u009f]/u.test(value)
const plainObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value)
const exactly = (value: Record<string, unknown>, keys: readonly string[]) =>
  Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key))

function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null) {
    for (const inner of Object.values(value)) deepFreeze(inner)
    Object.freeze(value)
  }
  return value
}

function diagnosticScrubber(host: HostCall, patterns = true): (text: string) => string {
  const values = new Set<string>()
  const add = (value: string) => {
    if (!value) return
    values.add(value)
    try { values.add(encodeURIComponent(value)) } catch { /* Keep the original value. */ }
  }
  for (const secret of Object.values(host.secrets)) add(secret)
  for (const entry of Object.values(host.connections ?? {})) {
    const connection: unknown = entry
    if (!plainObject(connection) || connection.kind !== "postgres") continue
    if (typeof connection.password !== "string" || connection.password === "") continue
    add(connection.password)
    try { add(encodeURIComponent(connection.password)) } catch { /* Keep the original value. */ }
    try {
      const url = new URL("postgresql://host")
      url.password = connection.password
      add(url.password)
    } catch { /* Keep the original value. */ }
  }
  const literals = [...values].sort((a, b) => b.length - a.length)
    .map(value => value.replace(/[\\^$.*+?()[\]{}|]/gu, "\\$&"))
  const known = literals.length ? new RegExp("\\[redacted\\]|" + literals.join("|"), "gu") : undefined
  const scrubValues = (text: string) => known === undefined ? text : text.replace(known,
    value => value.split(/\r?\n/u).map(() => "[redacted]").join("\n"))
  if (!patterns) return scrubValues
  return text => scrubValues(text)
      .replace(/rsp1_[A-Za-z0-9_-]+/gu, "[redacted]")
      .replace(/\b(Bearer|Basic)[ \t]+[A-Za-z0-9._~+/=-]+/giu, "$1 [redacted]")
      .replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/gu, "[redacted]")
      .replace(/(\b[a-z][a-z0-9+.-]*:\/\/)[^\s/?#"'<>]+@/giu, "$1[redacted]@")
      .replace(/(\b(?:api[-_]?key|password|secret|token)\b[ \t]*[:=][ \t]*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s&#;,]+)/giu, "$1[redacted]")
}

function scrubProblemFields(fields: Record<string, unknown>, scrub: (text: string) => string): Record<string, unknown> {
  // The replacer sees the values returned by author JSON hooks.
  return JSON.parse(JSON.stringify(fields, (_key, value: unknown) =>
    typeof value === "string" ? scrub(value) : value)) as Record<string, unknown>
}

function developmentException(host: HostCall, error: unknown, field: "message" | "stack"): string | undefined {
  if (host.dev?.showErrors !== true) return undefined
  try {
    const text = error instanceof Error ? error[field] : field === "message" ? String(error) : undefined
    return typeof text === "string" ? diagnosticScrubber(host)(text) : undefined
  } catch {
    // An exception can have getters or a conversion that throws.
    return undefined
  }
}

function exceptionMessage(host: HostCall, summary: string, error: unknown): string {
  const detail = developmentException(host, error, "message")
  return detail ? summary + ": " + detail : summary + "."
}

type NodeTls = {
  checkServerIdentity(hostname: string, cert: unknown): Error | undefined
}
type NodeNet = {
  isIP(input: string): number
}
const dnsServerNamePattern = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/u

function buildPostgresConnection(connection: unknown): PostgresConnection | undefined {
  if (!plainObject(connection) || connection.kind !== "postgres"
    || !exactly(connection, ["kind", "host", "port", "database", "user", "password", "tls"])
    || typeof connection.host !== "string" || connection.host === ""
    || typeof connection.port !== "number" || !Number.isInteger(connection.port) || connection.port <= 0 || connection.port > 65_535
    || typeof connection.database !== "string" || connection.database === ""
    || typeof connection.user !== "string" || connection.user === ""
    || typeof connection.password !== "string" || connection.password === ""
    || !plainObject(connection.tls)
    || !Object.hasOwn(connection.tls, "serverName")
    || !Object.keys(connection.tls).every(key => key === "serverName" || key === "ca")) {
    return undefined
  }
  const serverName = connection.tls.serverName
  const ca = Object.hasOwn(connection.tls, "ca") ? connection.tls.ca : undefined
  if (typeof serverName !== "string" || (ca !== undefined && (typeof ca !== "string" || ca === ""))) {
    return undefined
  }
  const tls = node?.getBuiltinModule?.("node:tls") as NodeTls | undefined
  const net = node?.getBuiltinModule?.("node:net") as NodeNet | undefined
  if (typeof tls?.checkServerIdentity !== "function" || typeof net?.isIP !== "function") {
    throw new Error("PostgreSQL connections require Node TLS certificate verification.")
  }
  const ipVersion = net.isIP(serverName)
  if (ipVersion === 0 && (serverName.length === 0 || serverName.length > 253 || !dnsServerNamePattern.test(serverName))) {
    return undefined
  }
  const checkServerIdentity = Object.freeze((_host: string, certificate: unknown): Error | undefined =>
    tls.checkServerIdentity(serverName, certificate))
  const ssl: PostgresConnection["ssl"] = Object.freeze({
    rejectUnauthorized: true as const,
    ...(ca !== undefined ? { ca } : {}),
    ...(ipVersion === 0 ? { servername: serverName } : {}),
    checkServerIdentity,
  })
  return Object.freeze({
    host: connection.host,
    port: connection.port,
    database: connection.database,
    user: connection.user,
    password: connection.password,
    ssl,
  })
}

function configuredConnections(declared: DeclaredFunction["connections"], host: HostCall,
  onRead: () => void): CallContext["connections"] {
  const available = host.connections ?? {}
  const connections: Record<string, PostgresConnection | TcpConnection> = {}
  for (const { name, kind } of declared) {
    const connection: unknown = Object.hasOwn(available, name) ? available[name] : undefined
    let value: PostgresConnection | TcpConnection | undefined
    if (kind === "postgres") {
      value = buildPostgresConnection(connection)
    } else if (kind === "tcp" && plainObject(connection) && connection.kind === "tcp"
      && typeof connection.host === "string" && connection.host !== ""
      && typeof connection.port === "number" && Number.isInteger(connection.port)
      && connection.port > 0 && connection.port <= 65_535) {
      value = Object.freeze({ host: connection.host, port: connection.port })
    }
    if (value === undefined) {
      throw new Error("The host must supply the " + kind + " connection " + name + ".")
    }
    Object.defineProperty(connections, name, { enumerable: true, get() { onRead(); return value } })
  }
  return Object.freeze(connections)
}

// A fact about the caller as the platform sends it: base64url, without padding, of its JSON.
function readCallFact(value: string | null): unknown {
  if (value === null || !/^[A-Za-z0-9_-]{1,16384}$/u.test(value)) return undefined
  try {
    const bytes = Uint8Array.from(atob(value.replace(/-/gu, "+").replace(/_/gu, "/")), character => character.charCodeAt(0))
    return JSON.parse(utf8.decode(bytes))
  } catch {
    return undefined
  }
}

// The party of a page call, null for the person's own name, or undefined for a malformed value.
function readChosenParty(value: string): ChosenParty | null | undefined {
  const party = readCallFact(value)
  if (party === null) return null
  if (!plainObject(party) || !exactly(party, ["register", "party"]) || !isFact(party.register)
    || !isFact(party.party)) return undefined
  return Object.freeze({ register: party.register, party: party.party })
}

// Each caller kind has a fixed shape and accepts future via tokens.
function readCaller(value: string | null): Caller | undefined {
  const caller = readCallFact(value)
  if (!plainObject(caller) || typeof caller.via !== "string" || !/^[a-z0-9-]{1,64}$/u.test(caller.via)) return undefined
  if (caller.kind === "person" && exactly(caller, ["kind", "via", "person"])) {
    const { person } = caller
    if (!plainObject(person) || !exactly(person, ["subject", "issuer", "signInKind", "claims"]) || !isFact(person.subject)
      || !isFact(person.issuer) || !isFact(person.signInKind) || !plainObject(person.claims)) return undefined
    return deepFreeze({ kind: "person", via: caller.via, person: {
      subject: person.subject, issuer: person.issuer, signInKind: person.signInKind, claims: person.claims,
    } })
  }
  if (caller.kind === "service" && exactly(caller, ["kind", "via", "role", "clientId"])
    && (caller.role === null || isFact(caller.role)) && isFact(caller.clientId)) {
    return Object.freeze({ kind: "service", via: caller.via, role: caller.role, clientId: caller.clientId })
  }
  if (caller.kind === "public" && caller.via === "public" && exactly(caller, ["kind", "via"])) {
    return Object.freeze({ kind: "public", via: "public" })
  }
  return undefined
}

// Session names a verified delivery's event and its receipt time, and keys the call on the event.
function readWebhook(read: (header: string) => string | null): CallContext["webhook"] {
  const eventId = read("registry-call-webhook-event")
  const receivedAt = read("registry-call-webhook-received-at")
  if (eventId === null || !/^[\x20-\x7e]{1,256}$/u.test(eventId) || read("registry-call-key") !== "webhook:" + eventId
    || receivedAt === null || !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/u.test(receivedAt)) return undefined
  const at = new Date(receivedAt)
  if (Number.isNaN(at.getTime()) || at.toISOString() !== receivedAt) return undefined
  return Object.freeze({ eventId, receivedAt: at, delivery: "inline" })
}

// The names a Connection header lists, which are the connection's own too.
function connectionNames(headers: Headers): string[] {
  return (headers.get("connection") ?? "").split(",").map(name => name.trim().toLowerCase()).filter(Boolean)
}

const sessionCookieNames = ["__host-registry-session", "registry-session", "__host-registry-signin", "registry-signin"]
const namespacedSessionCookieName = /^(?:__host-)?registry-(?:session|signin)-[0-9a-f]{32}$/u
const browserIssuerCookieName = /^(?:__secure-)?rstack_dev_session_[0-9a-f]{32}$/u

function isPrivateBrowserCookieName(name: string): boolean {
  const canonical = name.trim().toLowerCase()
  return sessionCookieNames.includes(canonical) || namespacedSessionCookieName.test(canonical)
    || browserIssuerCookieName.test(canonical)
}

// Strip platform credentials and headers, and headers owned by the connection.
const visitorHeaders = ["forwarded", "user-agent", "x-forwarded-for", "x-request-id", "traceparent", "tracestate", "baggage"]

function handlerHeaders(headers: Headers, page: boolean, publicCall: boolean): Headers {
  const connection = connectionNames(headers)
  const kept = new Headers()
  for (const [name, value] of headers) {
    if (name === "authorization" || name.startsWith("registry-") || name.startsWith("x-envoy-")
      || hopByHop.includes(name) || connection.includes(name) || publicCall && visitorHeaders.includes(name)) continue
    if (name === "cookie") {
      if (page) {
        const cookies = value.split(/[;,]/u).map(pair => pair.trim()).filter(pair =>
          pair && !isPrivateBrowserCookieName(pair.split("=", 1)[0]!))
        if (cookies.length) kept.set(name, cookies.join("; "))
      }
      continue
    }
    kept.append(name, value)
  }
  return kept
}

function protectPublicAnswer(answer: Response): Response {
  const headers = answer.headers
  for (const name of [...headers.keys()]) {
    if (name.startsWith("registry-") || name.startsWith("x-envoy-")
      || name === "authorization" || name === "set-cookie" || visitorHeaders.includes(name)) headers.delete(name)
  }
  headers.set("cache-control", "no-store")
  return answer
}

// Keep the handler's ordinary headers and cookies. Write the call ID and outcome here, and
// default to private and nosniff unless the handler set its own.
function answerHeaders(headers: Headers, callId: string | undefined, uncertain = false): Headers {
  const connection = connectionNames(headers)
  const kept = new Headers()
  for (const [name, value] of headers) {
    if (!name.startsWith("registry-") && !hopByHop.includes(name) && !connection.includes(name)) kept.append(name, value)
  }
  if (callId !== undefined) kept.set(functionCallHeaders.id, callId)
  if (uncertain) kept.set(functionOutcomeHeader, "unknown")
  if (!kept.has("cache-control")) kept.set("cache-control", "private, no-store")
  if (!kept.has("x-content-type-options")) kept.set("x-content-type-options", "nosniff")
  return kept
}

function problem(status: number, suffix: string, title: string, detail: string, callId: string | undefined,
  outcomeUnknown: boolean, headers: Record<string, string> = {}, extra: Record<string, unknown> = {}): Response {
  const body = { type: problemType + suffix, title, status, code: "function." + suffix, detail,
    ...(callId === undefined ? {} : { traceId: callId }), outcomeUnknown, ...extra }
  return new Response(JSON.stringify(body), {
    status, headers: answerHeaders(new Headers({ ...headers, "content-type": "application/problem+json" }), callId, outcomeUnknown),
  })
}

const doorProblems = {
  expired: { from: 401, status: 401, suffix: "sign-in-expired", title: "Sign-in expired", detail: "Sign in again to call this function." },
  "call-ended": { from: 403, status: 504, suffix: "timeout", title: "Function timed out", detail: "The call's deadline passed." },
  restarted: { from: 503, status: 503, suffix: "busy", title: "Function busy", detail: "Try again later." },
  busy: { from: 503, status: 503, suffix: "busy", title: "Function busy", detail: "Try again later." },
  unavailable: { from: 503, status: 503, suffix: "busy", title: "Function busy", detail: "Try again later." },
  "rate-limited": { from: 429, status: 429, suffix: "rate-limited", title: "Function rate limited",
    detail: "The limit for service calls has been reached. Try again later." },
  refused: { from: 403, status: 500, suffix: "failed", title: "Function failed", detail: "The requested product is unavailable to this function." },
  "declaration-mismatch": { from: 409, status: 503, suffix: "not-started", title: "Function not started",
    detail: "The function and service declaration differ. Try again." },
} as const
type DoorProblem = keyof typeof doorProblems
type FailedSwap = { kind: DoorProblem; retryAfter: string }

function hostLog(host: HostCall, name: string, callId: string | undefined, publicCall = false): CallContext["log"] {
  const write = (level: string): FunctionLog => message => {
    if (publicCall) return
    const text = host.dev?.showErrors === true ? diagnosticScrubber(host, false)(String(message)) : String(message)
    for (const line of text.split(/\r?\n/u)) host.log({ level, function: name, callId, message: line })
  }
  return Object.freeze({ debug: write("debug"), info: write("info"), warn: write("warn"), error: write("error") })
}

type NodeAnswer = {
  readonly statusCode?: number
  readonly rawHeaders: readonly string[]
  on(event: "data", listener: (chunk: Uint8Array) => void): unknown
  on(event: "end", listener: () => void): unknown
  on(event: "error", listener: (error: Error) => void): unknown
  resume(): unknown
  destroy(): unknown
}
type NodeHttp = {
  request(options: { socketPath: string; method: string; path: string; headers: Record<string, string>; signal: AbortSignal },
    answer: (answer: NodeAnswer) => void): { on(event: "error", listener: (error: Error) => void): unknown; end(body?: Uint8Array): unknown }
}

type Dispatch = { writes: number; writeStarts: number; pending: number; unconfirmedWrites: number; outboundMarked: boolean }

function countWrite(dispatch: Dispatch): void {
  dispatch.writes++
  dispatch.writeStarts++
}
type DispatchContext = {
  getStore(): Dispatch | undefined
  run<T>(dispatch: Dispatch, invoke: () => T): T
  exit<T>(invoke: () => T): T
}

const yieldToHost = (node?.getBuiltinModule?.("node:timers") as
  { setImmediate(callback: () => void): unknown } | undefined)?.setImmediate ?? ((callback: () => void) => setTimeout(callback, 0))
const AsyncLocalStorage = (node?.getBuiltinModule?.("node:async_hooks") as
  { AsyncLocalStorage: new () => DispatchContext } | undefined)?.AsyncLocalStorage
type OutboundTracking = {
  context: DispatchContext
  active: Set<Dispatch>
  capturedFetch: typeof fetch
  sendOwned<T>(trace: string, send: () => Promise<T>, owner?: Dispatch): Promise<T>
  wrapFetch(): void
}
const dispatchContextKey = Symbol.for("@registrystack/client/functions/dispatch")
const hostGlobal = globalThis as typeof globalThis & { [dispatchContextKey]?: OutboundTracking }

type DiagnosticRequest = {
  method?: string; headers?: unknown; upgrade?: string; res?: { statusCode?: number }; getHeader?(name: string): unknown; once?(event: "close", listener: () => void): void
}
type RequestEvent = { request?: DiagnosticRequest; response?: { statusCode?: number; headers?: unknown } }
type ObservedRequest = { dispatches: Dispatch[]; write: boolean; status?: number; marked: boolean }

function diagnosticOutcomeUnknown(headers: unknown): boolean {
  const asText = (value: unknown) => typeof value === "string" ? value
    : value instanceof Uint8Array ? new TextDecoder().decode(value) : undefined
  if (Array.isArray(headers)) {
    // Undici supplies a flat array of header name and value pairs.
    for (let index = 0; index + 1 < headers.length; index += 2) {
      if (asText(headers[index])?.toLowerCase() === functionOutcomeHeader
        && hasUnknownFunctionOutcome(asText(headers[index + 1]))) return true
    }
    return false
  }
  return plainObject(headers) && Object.entries(headers).some(([name, value]) =>
    name.toLowerCase() === functionOutcomeHeader && (Array.isArray(value) ? value : [value])
      .some(item => hasUnknownFunctionOutcome(asText(item))))
}

function diagnosticHeader(request: DiagnosticRequest, header: string): unknown {
  if (request.getHeader !== undefined) return request.getHeader(header)
  const { headers } = request
  // Undici publishes the outgoing header names and values in a flat array.
  if (!Array.isArray(headers)) return undefined
  for (let index = 0; index + 1 < headers.length; index += 2) {
    const name: unknown = headers[index]
    if (typeof name === "string" && name.toLowerCase() === header) return headers[index + 1]
  }
  return undefined
}

function isWriteMethod(method: string): boolean {
  const upper = method.toUpperCase()
  return upper !== "GET" && upper !== "HEAD"
}

function knownOutboundAnswer(status: number | undefined): boolean {
  return status !== undefined && (status >= 200 && status < 300 || status >= 400 && status < 500)
}

function fetchMayWrite(input: RequestInfo | URL, init?: RequestInit): boolean {
  // Let fetch evaluate accessors and coerce method values just once. An
  // option we cannot read without changing that behaviour may be a write.
  try {
    if (init !== undefined && init !== null) {
      const method = Object.getOwnPropertyDescriptor(init, "method")
      if (method !== undefined) {
        if (!("value" in method)) return true
        if (method.value !== undefined) return typeof method.value !== "string" || isWriteMethod(method.value)
      } else {
        const prototype = Object.getPrototypeOf(init)
        if (prototype !== Object.prototype && prototype !== null) return true
      }
    }
    return input instanceof Request && isWriteMethod(Reflect.get(Request.prototype, "method", input))
  } catch {
    return true
  }
}

function installOutboundTracking(): OutboundTracking | undefined {
  const diagnostics = node?.getBuiltinModule?.("node:diagnostics_channel") as {
    subscribe(name: string, listener: (message: RequestEvent) => void): void
  } | undefined
  if (AsyncLocalStorage === undefined || diagnostics === undefined) return undefined
  const context = new AsyncLocalStorage()
  const active = new Set<Dispatch>()
  const capturedFetch = globalThis.fetch.bind(globalThis)
  const ownedTraces = new Map<string, Dispatch | null>()
  const pending = new WeakMap<DiagnosticRequest, ObservedRequest>()
  const observeMarker = (entry: ObservedRequest, headers: unknown) => {
    if (entry.marked || !diagnosticOutcomeUnknown(headers)) return
    entry.marked = true
    for (const dispatch of entry.dispatches) dispatch.outboundMarked = true
  }
  const finish = ({ request, response }: RequestEvent, answered: boolean) => {
    if (request === undefined) return
    const entry = pending.get(request)
    if (entry === undefined) return
    pending.delete(request)
    observeMarker(entry, response?.headers)
    const known = answered && !entry.marked && knownOutboundAnswer(response?.statusCode ?? entry.status)
    // Node bypasses response diagnostics on a 101 handoff. Its close event still
    // exposes the reply, even for headers unavailable at request creation.
    const switched = !answered && request.res?.statusCode === 101
    for (const dispatch of entry.dispatches) {
      dispatch.pending--
      if (switched && !entry.write) {
        countWrite(dispatch)
        dispatch.unconfirmedWrites++
      }
      if (entry.write && known) dispatch.unconfirmedWrites--
    }
  }
  const start = ({ request }: RequestEvent) => {
    if (request?.method === undefined || pending.has(request)) return
    // A proxy tunnel and the request inside it are reported separately.
    if (request.method.toUpperCase() === "CONNECT") return
    const trace = diagnosticHeader(request, "traceparent")
    const owner = typeof trace === "string" ? ownedTraces.get(trace) : undefined
    if (typeof trace === "string" && owner !== undefined) ownedTraces.delete(trace)
    if (owner === null || (owner === undefined && active.size === 0)) return
    // A pool can dispatch a queued request in a different handler's context.
    // Charge every handler active when Node first reports the request.
    const dispatches = owner === undefined ? [...active] : [owner]
    const write = owner === undefined && (isWriteMethod(request.method)
      || Boolean(request.upgrade || diagnosticHeader(request, "upgrade")))
    pending.set(request, { dispatches, write, marked: false })
    for (const dispatch of dispatches) {
      dispatch.pending++
      if (write) {
        countWrite(dispatch)
        dispatch.unconfirmedWrites++
      }
    }
    request.once?.("close", () => finish({ request }, false))
  }
  const sendOwned: OutboundTracking["sendOwned"] = async (trace, send, owner) => {
    ownedTraces.set(trace, owner ?? null)
    try {
      return await context.exit(send)
    } finally {
      ownedTraces.delete(trace)
    }
  }
  let trackedFetch: typeof fetch | undefined
  const wrapFetch = () => {
    const original = globalThis.fetch
    if (typeof original !== "function" || original === trackedFetch) return
    trackedFetch = function (this: unknown, ...args: Parameters<typeof fetch>) {
      const current = context.getStore()
      if (current === undefined) return Reflect.apply(original, this, args)
      const write = fetchMayWrite(...args)
      if (write) {
        countWrite(current)
        current.unconfirmedWrites++
      }
      const response = Reflect.apply(original, this, args)
      current.pending++
      return response.then(answer => {
        if (hasUnknownFunctionOutcome(answer.headers.get(functionOutcomeHeader))) current.outboundMarked = true
        else if (write && !answer.redirected && knownOutboundAnswer(answer.status)) current.unconfirmedWrites--
        return answer
      }).finally(() => { current.pending-- })
    }
    globalThis.fetch = trackedFetch
  }
  diagnostics.subscribe("undici:request:create", start)
  diagnostics.subscribe("undici:request:headers", ({ request, response }) => {
    const entry = request === undefined ? undefined : pending.get(request)
    if (entry !== undefined) {
      entry.status = response?.statusCode
      observeMarker(entry, response?.headers)
    }
  })
  diagnostics.subscribe("undici:request:trailers", event => finish(event, true))
  diagnostics.subscribe("undici:request:error", event => finish(event, false))
  // A native request can send body chunks before request.start fires.
  diagnostics.subscribe("http.client.request.created", start)
  diagnostics.subscribe("http.client.response.finish", event => finish(event, true))
  wrapFetch()
  return { context, active, capturedFetch, sendOwned, wrapFetch }
}

// Each function bundle has a copy of the binding. They share the host's tracker.
const outboundTracking = hostGlobal[dispatchContextKey] ??= installOutboundTracking()

function runHandler<T>(dispatch: Dispatch, invoke: () => T): T {
  outboundTracking?.wrapFetch()
  outboundTracking?.active.add(dispatch)
  return outboundTracking === undefined ? invoke() : outboundTracking.context.run(dispatch, invoke)
}

async function sendDoorRequest(door: Door, callId: string, input: RequestInfo | URL,
    init: RequestInit & { headers: Headers | Record<string, string> }, owner?: Dispatch): Promise<Response> {
  if (outboundTracking === undefined) return door.fetch(input, init)
  // Only this hop uses this span. The gateway sets the product's trace
  // context after the swap. A diagnostic can consume this marker once.
  const span = crypto.randomUUID().replaceAll("-", "").slice(0, 16)
  const trace = "00-" + callId + "-" + span + "-01"
  if (init.headers instanceof Headers) init.headers.set("traceparent", trace)
  else init.headers.traceparent = trace
  return await outboundTracking.sendOwned(trace, () => door.fetch(input, init), owner)
}

// A fetch over a Unix socket, which Node.js's own fetch cannot reach.
function socketFetch(socketPath: string): typeof fetch {
  const http = node?.getBuiltinModule?.("node:http") as NodeHttp | undefined
  if (http === undefined) throw new TypeError("A unix: productsUrl needs Node.js 22.3 or later.")
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    const request = new Request(input, init)
    const url = new URL(request.url)
    const body = request.body === null ? undefined : new Uint8Array(await request.arrayBuffer())
    request.signal.throwIfAborted()
    return await new Promise<Response>((resolve, reject) => {
      const outgoing = http.request({
        socketPath, method: request.method, path: url.pathname + url.search, headers: Object.fromEntries(request.headers),
        signal: request.signal,
      }, answer => {
        const headers = new Headers()
        for (let index = 0; index + 1 < answer.rawHeaders.length; index += 2) {
          headers.append(answer.rawHeaders[index]!, answer.rawHeaders[index + 1]!)
        }
        const status = answer.statusCode ?? 502
        if (request.method === "HEAD" || status === 204 || status === 304) {
          answer.resume()
          resolve(new Response(null, { status, headers }))
          return
        }
        let open = true
        resolve(new Response(new ReadableStream<Uint8Array>({
          start(controller) {
            answer.on("data", chunk => { if (open) controller.enqueue(new Uint8Array(chunk)) })
            answer.on("end", () => { if (open) controller.close() })
            answer.on("error", error => { if (open) controller.error(error) })
          },
          cancel() {
            open = false
            answer.destroy()
          },
        }), { status, headers }))
      })
      outgoing.on("error", reject)
      outgoing.end(body)
    })
  }) as typeof fetch
}

// The internal door the function reaches its products through, as the host names it.
function doorAt(address: string): Door {
  if (/^unix:\/[^\u0000]*$/u.test(address)) return { base: "http://localhost", fetch: socketFetch(address.slice(5)) }
  if (/^(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\]):[0-9]{1,5}$/u.test(address)) {
    return { base: "http://" + address, fetch: outboundTracking?.capturedFetch ?? globalThis.fetch }
  }
  throw new TypeError("The host's productsUrl must be <host>:<port>, or unix: and an absolute path.")
}

function notStarted(request: Request): Response {
  const id = request.headers.get(functionCallHeaders.id)
  const publicCall = readCaller(request.headers.get(functionCallHeaders.caller))?.kind === "public"
  const answer = problem(503, "not-started", "Function not started", "The function did not start this call. Try again.",
    !publicCall && id !== null && callIdPattern.test(id) ? id : undefined, false, { "retry-after": "1" })
  return publicCall ? protectPublicAnswer(answer) : answer
}

type AnswerEnd = "completed" | "timeout" | "idle" | "max" | "caller-gone" | "failed"

async function releasePass(name: string, callId: string, pass: string, host: HostCall, status: number,
    answerEnded: AnswerEnd, publicCall: boolean, productRefused = false): Promise<void> {
  const log = hostLog(host, name, callId, publicCall)
  try {
    const door = doorAt(host.productsUrl)
    const ending = await sendDoorRequest(door, callId, door.base + "/registry-call-pass", {
      method: "DELETE",
      headers: {
        authorization: "Bearer " + pass, [functionDoorHeaders.bundleDigest]: host.bundleDigest,
        [functionDoorHeaders.status]: String(status),
        "registry-function-answer-ended": answerEnded,
        ...(productRefused && { [functionDoorHeaders.productRefused]: "true" }),
      },
      signal: AbortSignal.timeout(2_000), redirect: "error",
    })
    await ending.body?.cancel()
    if (ending.status !== 204) log.warn("The platform did not confirm the end of the call (" + ending.status + ").")
  } catch (error) {
    log.warn(exceptionMessage(host, "The platform did not confirm the end of the call", error))
  }
}

// Wait for actual bytes or EOF before committing a declared stream's status.
async function firstAnswerChunk(body: ReadableStream<Uint8Array> | null, expiresAt: number, ended: Promise<"ended">,
    signal: AbortSignal, log: CallContext["log"], host: HostCall): Promise<Uint8Array | undefined | "ended"> {
  if (body === null) return performance.now() >= expiresAt ? "ended" : undefined
  const reader = body.getReader()
  const cancel = (reason: unknown) => {
    void reader.cancel(reason).catch(error => log.warn(exceptionMessage(host, "The answer's body did not stop", error)))
  }
  const abort = () => cancel(signal.reason)
  const read = async () => {
    let reads = 0
    while (performance.now() < expiresAt) {
      const next = await reader.read()
      if (next.done) return
      if (next.value.byteLength > 0) return next.value
      if (++reads % 64 === 0) await new Promise<void>(resolve => { yieldToHost(resolve) })
    }
  }
  signal.addEventListener("abort", abort, { once: true })
  try {
    if (signal.aborted) abort()
    const first = await Promise.race([read(), ended])
    if (first === "ended" || performance.now() >= expiresAt) {
      cancel(new DOMException("The function did not answer in time.", "TimeoutError"))
      return "ended"
    }
    return first
  } finally {
    signal.removeEventListener("abort", abort)
    reader.releaseLock()
  }
}

// Forward the answer until the hard deadline and signal every way its body can end.
function trackAnswerBody(body: ReadableStream<Uint8Array>, host: HostCall, log: CallContext["log"], options: {
  caller: AbortSignal
  early: AbortController
  sent: (cause: AnswerEnd) => void
  ended: Promise<unknown> | undefined
  expiresAt: number
  first: Uint8Array | undefined
}): ReadableStream<Uint8Array> {
  const { caller, early, sent, ended, expiresAt, first } = options
  const reader = body.getReader()
  const stream = first === undefined ? undefined : host.limits.stream
  const hardEnd = stream ? "max" : "timeout"
  let controller: ReadableStreamDefaultController<Uint8Array>
  let idleTimer: ReturnType<typeof setTimeout> | undefined
  let idleAt = Infinity
  let open = true
  const finish = (cause: AnswerEnd) => {
    open = false
    clearTimeout(idleTimer)
    caller.removeEventListener("abort", disconnect)
    sent(cause)
  }
  const stop = (cause: "idle" | "max" | "timeout" | "caller-gone", reason: unknown) => {
    if (!open) return
    finish(cause)
    controller.error(reason)
    early.abort(reason)
    void reader.cancel(reason).catch(error => log.warn(exceptionMessage(host, "The answer's body did not stop", error)))
  }
  const disconnect = () => stop("caller-gone", caller.reason)
  const cut = (cause: "idle" | "max" | "timeout") => {
    if (!open) return
    const message = cause === "idle" ? "The function's answer was idle for too long."
      : "The function's answer did not end by the call's deadline."
    log.error(message)
    stop(cause, new DOMException(message, "TimeoutError"))
  }
  const forward = (chunk: Uint8Array, now: number) => {
    controller.enqueue(chunk)
    // Only bytes handed to the host count as progress. A blocked reader can be idle too.
    if (stream && chunk.byteLength > 0) {
      clearTimeout(idleTimer)
      const idle = stream.idleSeconds * 1_000
      idleAt = now + idle
      if (idleAt < expiresAt) idleTimer = setTimeout(() => cut("idle"), idle)
    }
  }
  return new ReadableStream<Uint8Array>({
    start(output) {
      controller = output
      caller.addEventListener("abort", disconnect, { once: true })
      if (first !== undefined) forward(first, performance.now())
      void reader.closed.catch(error => {
        if (!open) return
        finish("failed")
        controller.error(error)
      })
      void ended?.then(() => cut(hardEnd))
    },
    async pull() {
      const next = await reader.read()
      if (!open) return
      // Ready reads can keep the timer callbacks from running.
      const now = performance.now()
      if (ended && now >= Math.min(idleAt, expiresAt)) {
        cut(idleAt < expiresAt ? "idle" : hardEnd)
      } else if (next.done) {
        finish("completed")
        controller.close()
      } else {
        forward(next.value, now)
      }
    },
    cancel(reason) {
      finish("caller-gone")
      early.abort(reason)
      return reader.cancel(reason)
    },
  }, { highWaterMark: 0 })
}

// Read at most the configured bytes before handing the handler a body. This
// also rejects an oversized request when the handler would ignore its body.
async function readBody(body: ReadableStream<Uint8Array>, limit: number, expiresAt: number, ended: Promise<unknown>,
  signal: AbortSignal): Promise<Blob | "body-too-large" | "ended" | "aborted"> {
  const reader = body.getReader()
  let bytes = new Uint8Array(0)
  let length = 0
  let reads = 0
  let open = true
  let stopped: "ended" | "aborted" | undefined
  const cancel = () => { if (open) void reader.cancel().catch(() => undefined) }
  const stop = (reason: "ended" | "aborted") => {
    stopped ??= reason
    cancel()
  }
  const abort = () => stop("aborted")
  void ended.then(() => stop("ended"))
  signal.addEventListener("abort", abort, { once: true })
  try {
    if (signal.aborted) abort()
    for (;;) {
      if (++reads % 64 === 0) await new Promise<void>(resolve => { yieldToHost(resolve) })
      // A stream that keeps its read promises ready can prevent the timer from running.
      if (performance.now() >= expiresAt) stop("ended")
      if (stopped !== undefined) return stopped
      const next = await reader.read()
      if (performance.now() >= expiresAt) stop("ended")
      if (stopped !== undefined) return stopped
      if (next.done) return new Blob([bytes.subarray(0, length)])
      if (next.value.byteLength === 0) continue
      const size = length + next.value.byteLength
      if (size > limit) {
        cancel()
        return "body-too-large"
      }
      if (size > bytes.byteLength) {
        const expanded = new Uint8Array(Math.min(limit, Math.max(size, bytes.byteLength * 2)))
        expanded.set(bytes.subarray(0, length))
        bytes = expanded
      }
      bytes.set(next.value, length)
      length = size
    }
  } finally {
    open = false
    signal.removeEventListener("abort", abort)
    reader.releaseLock()
  }
}

async function serveCall(name: string, declared: DeclaredFunction, handler: Handler, request: Request, host: HostCall): Promise<Response> {
  const arrivedAt = performance.now()
  const read = (header: string) => request.headers.get(header)
  const id = read(functionCallHeaders.id)
  const callId = id !== null && callIdPattern.test(id) ? id : undefined
  const timeout = read(functionCallHeaders.timeout)
  const caller = readCaller(read(functionCallHeaders.caller))
  const sentParty = caller?.kind === "person" ? read(functionCallHeaders.actingFor) : null
  const party = sentParty === null ? null : readChosenParty(sentParty)
  const publicCall = declared.public || caller?.kind === "public"
  const visitorId = publicCall ? undefined : callId
  const log = hostLog(host, name, callId, publicCall)
  const pass = read(functionCallHeaders.pass)
  const unavailable = () => {
    const answer = problem(500, "failed", "Function failed", "The function could not run this call.", visitorId, false)
    return publicCall ? protectPublicAnswer(answer) : answer
  }
  let door: Door
  try {
    door = doorAt(host.productsUrl)
  } catch (error) {
    log.error(exceptionMessage(host, "The host's productsUrl is invalid", error))
    return unavailable()
  }
  if (declared.store.length > 0 && host.store === undefined) {
    log.error("The host provides no store, so a function that lists store collections did not run.")
    if (callId !== undefined && pass !== null && passPattern.test(pass)) {
      await releasePass(name, callId, pass, host, 500, request.signal.aborted ? "caller-gone" : "completed", publicCall)
    }
    return unavailable()
  }
  const webhookCall = caller?.kind === "service" && caller.via === "webhook"
  const webhook = webhookCall ? readWebhook(read) : undefined
  if (webhookCall && webhook === undefined) {
    log.error("The call came without the platform's call headers, so the function did not run.")
    if (callId !== undefined && pass !== null && passPattern.test(pass)) {
      await releasePass(name, callId, pass, host, 500, request.signal.aborted ? "caller-gone" : "completed", publicCall)
    }
    return unavailable()
  }
  // A person or visitor needs a pass. A service caller may have no products.
  if (callId === undefined || timeout === null || !timeLeftPattern.test(timeout) || caller === undefined || party === undefined
    || declared.public !== (caller.kind === "public")
    || (pass !== null && !passPattern.test(pass)) || (caller.kind !== "service" && pass === null)) {
    log.error("The call came without the platform's call headers, so the function did not run.")
    return unavailable()
  }
  const firstByteExpiresAt = arrivedAt + Number(timeout)
  let expiresAt = firstByteExpiresAt
  const remaining = () => Math.max(0, expiresAt - performance.now())
  let deadline = new Date(Date.now() + remaining())
  const early = new AbortController()
  let end!: () => void
  const ended = new Promise<"ended">(resolve => { end = () => resolve("ended") })
  const schedule = (seconds: number) => {
    // The signal aborts a margin before the deadline, so the answer still reaches the caller in time.
    const margin = Math.min(250, Math.floor(seconds * 100))
    return [
      setTimeout(() => early.abort(new DOMException("The call's deadline is near.", "TimeoutError")),
        Math.ceil(Math.max(0, remaining() - margin))),
      setTimeout(end, Math.ceil(remaining())),
    ]
  }
  let timers = schedule(host.limits.timeoutSeconds)
  const signal = AbortSignal.any([request.signal, early.signal])
  const dispatch: Dispatch = { writes: 0, writeStarts: 0, pending: 0, unconfirmedWrites: 0, outboundMarked: false }
  const work: Promise<unknown>[] = []
  let pendingWork = 0
  let connectionReads = 0
  const outcomeUnknown = () => connectionReads > 0 || dispatch.writes > 0 || dispatch.pending > 0 ||
    dispatch.outboundMarked || work.length > 0
  const writeActivity = () => connectionReads + dispatch.writeStarts + work.length
  const suppliedKey = publicCall || webhookCall ? null : read("idempotency-key")
  const callKey = webhook ? "webhook:" + webhook.eventId : suppliedKey || (caller.kind !== "service" ? callId : undefined)
  const callerKey = functionCallerKey(caller)
  const idempotencyKey: CallContext["idempotencyKey"] = (label, ...parts) => {
    if (callKey === undefined) throw new TypeError("Deriving an idempotency key for this call requires an Idempotency-Key header.")
    return deriveFunctionKey(host.serviceId, name, callerKey, callKey, label, ...parts)
  }
  const writeCounts = new Map<string, number>()
  let warned = false
  const writeIdempotencyKey = (operationId: string, supplied?: string) => {
    if (!suppliedKey && caller.kind === "person" && !warned) {
      warned = true
      log.warn("This call has no Idempotency-Key header. Retries of this call are not deduplicated by a caller-supplied key.")
    }
    const index = writeCounts.get(operationId) ?? 0
    writeCounts.set(operationId, index + 1)
    if (supplied === "random") return crypto.randomUUID()
    return supplied ?? idempotencyKey("auto", operationId, index)
  }
  let failedSwap: FailedSwap | undefined
  let loggedPassEnd = false
  let productRefused = false
  const failedProducts = new WeakMap<RegistryError, string>()
  const callerDoorAnswers = new WeakSet<Response>()
  const refusedMutations = new WeakSet<AbortSignal>()
  let pendingMutations = 0
  let mutationOutcomeUnknown = false
  const unresolvedEffect = () => pendingMutations > 0 || mutationOutcomeUnknown || dispatch.unconfirmedWrites > 0 ||
    dispatch.outboundMarked || dispatch.pending > 0 || pendingWork > 0
  // A store write has no request signal: the platform never refuses it at the door.
  const observeMutation = (requestSignal?: AbortSignal) => {
    pendingMutations++
    countWrite(dispatch)
    return (outcome: "unknown" | "written" | "not-written") => {
      pendingMutations--
      if (outcome === "not-written" || requestSignal !== undefined && refusedMutations.has(requestSignal)) dispatch.writes--
      else mutationOutcomeUnknown ||= outcome === "unknown"
    }
  }
  const failureAnswer = (status: number, suffix: string, title: string, detail: string, retryAfter?: string,
    extra: Record<string, unknown> = {}) => {
    const serviceRetry = caller.kind === "service" && ["upstream-failed", "timeout", "busy"].includes(suffix)
    const retry = retryAfter ?? (serviceRetry || suffix === "busy" || suffix === "not-started" ? "1" : undefined)
    const scrub = diagnosticScrubber(host)
    return problem(serviceRetry ? 503 : status, suffix, scrub(title), scrub(detail), visitorId, outcomeUnknown(),
      retry === undefined ? {} : { "retry-after": retry }, scrubProblemFields(extra, scrub))
  }
  let answerEnded: AnswerEnd | undefined
  const timeoutAnswer = () => {
    answerEnded = request.signal.aborted ? "caller-gone" : "timeout"
    return failureAnswer(504, "timeout", "Function timed out", "The function did not answer in time.")
  }
  const unknownErrorAnswer = (headers?: Headers) => {
    log.warn("The function's error answer could not be sent with a known outcome. The answer status was changed to 503.")
    return problem(503, "busy", "Function busy", "The function may have made a change.", visitorId, true,
      { "retry-after": headers?.get("retry-after") ?? "1" })
  }
  const swapAnswer = ({ kind, retryAfter }: FailedSwap) => {
    const { status, suffix, title, detail } = doorProblems[kind]
    if (kind === "declaration-mismatch" && !outcomeUnknown()) return notStarted(request)
    const limited = kind === "rate-limited" && outcomeUnknown()
    return failureAnswer(limited ? 503 : status, suffix, title, detail,
      kind === "rate-limited" || suffix === "busy" ? retryAfter : undefined)
  }
  const productAnswer = (error: RegistryError, product: string): Response | undefined => {
    const { status, retryAfterSeconds, code } = error
    if (status === 429 || status === 503 && retryAfterSeconds !== undefined) {
      return failureAnswer(503, "busy", "Function busy", "A product is busy. Try again later.", String(retryAfterSeconds ?? 1))
    }
    if (status === 412) return failureAnswer(412, "precondition-failed", "Product precondition failed", "The product refused a precondition.", undefined, { product })
    if (status !== undefined && [403, 404, 409, 413, 422].includes(status)) {
      return failureAnswer(status, "product-refused", "Product refused", "The product refused the request.", undefined,
        { product, ...(code && { productCode: code }) })
    }
    if (status === 401) log.error("The product " + product + " returned 401.")
    if (status === 401 || (status ?? 0) >= 500 || error.kind === "unreachable") {
      const timedOut = error.reason === "timeout" || status === 504
      return failureAnswer(timedOut ? 504 : 502, "upstream-failed", "Product unavailable",
        timedOut ? "The product did not answer in time." : "The product could not complete the request.", undefined, { product })
    }
  }
  const doorFetch = (product: string, authority: "caller" | "service") => (async (input: RequestInfo | URL, init?: RequestInit,
    operation?: { readonly mutating?: boolean }) => {
    const headers = new Headers(init?.headers)
    headers.set(functionDoorHeaders.authority, authority)
    headers.set(functionDoorHeaders.declarationDigest, host.declarationDigest)
    headers.set(functionDoorHeaders.bundleDigest, host.bundleDigest)
    const requestSignal = init?.signal ? AbortSignal.any([init.signal, signal]) : signal
    requestSignal.throwIfAborted()
    const write = operation?.mutating === true
    dispatch.pending++
    const response = await sendDoorRequest(door, callId, input, { ...init, headers, signal: requestSignal }, dispatch)
      .finally(() => { dispatch.pending-- })
    const sessionAnswer = response.headers.get("registry-session-answer") === "1"
    if (publicCall && !sessionAnswer && response.status >= 400 && response.status < 500) productRefused = true
    if (sessionAnswer && response.body !== null
      && response.headers.get("content-type")?.split(";", 1)[0]?.trim() === "application/problem+json") {
      const body = await readBody(response.clone().body!, 4096, expiresAt, ended, requestSignal)
      if (typeof body !== "string") {
        if (authority === "caller") callerDoorAnswers.add(response)
        let refusal: unknown
        try { refusal = JSON.parse(await body.text()) } catch { refusal = undefined }
        const code = plainObject(refusal) && typeof refusal.code === "string" ? refusal.code : ""
        const kind = code.slice("session.".length) as DoorProblem
        if (code === "session." + kind && Object.hasOwn(doorProblems, kind) && response.status === doorProblems[kind].from
          && plainObject(refusal) && refusal.type === sessionProblemType + kind && refusal.status === response.status) {
          if (write && init?.signal) refusedMutations.add(init.signal)
          if (kind === "refused") log.error("The platform refused a call to " + product + ".")
          if (kind === "call-ended") markFunctionCallEnded(response)
          if (kind === "call-ended" && !loggedPassEnd && host.limits.stream?.productCalls === false
            && performance.now() >= firstByteExpiresAt) {
            loggedPassEnd = true
            log.error("The call pass ended after limits.timeoutSeconds (" + host.limits.timeoutSeconds +
              " s), so this product call was refused. Declare limits.stream.productCalls: true to call a product for the whole stream.")
          }
          failedSwap ??= { kind, retryAfter: response.headers.get("retry-after") ?? "1" }
        }
      }
    }
    return response
  })
  const makeClients = (products: DeclaredFunction["products"], authority: "caller" | "service") => {
    const clients: Record<string, unknown> = {}
    for (const [product, { member, client, kind }] of Object.entries(products)) {
      if (pass === null || (authority === "caller" && caller.kind !== "person")) {
        Object.defineProperty(clients, member, {
          enumerable: true,
          get() {
            throw new TypeError(authority === "caller"
              ? "A " + caller.via + " call has no person for asCaller to act as."
              : "This call has no credential for asService.")
          },
        })
      } else {
        const baseUrl = door.base + "/products/" + product
        const options = { baseUrl, token: () => pass, fetch: doorFetch(product, authority), writeIdempotencyKey,
          observeMutation, callerDoorAnswers,
          onFailure: (error: RegistryError) => { failedProducts.set(error, product) } }
        clients[member] = callerClient(kind, client, new Transport(options), baseUrl)
      }
    }
    return Object.freeze(clients)
  }
  const asCaller = makeClients(declared.products, "caller")
  const asService = makeClients(declared.serviceProducts, "service")
  const digest = /^(?:sha256:)?([0-9a-f]{64})$/u.exec(host.bundleDigest)?.[1]
  const makeContext = () => Object.freeze({
    ...(declared.page ? { asCaller } : {}),
    ...(Object.keys(asService).length ? { asService } : {}),
    ...(webhook ? { webhook } : {}),
    caller,
    chosenParty: () => {
      if (sentParty !== null) return party
      throw new FunctionProblem(500, "function.party-unknown", caller.kind === "person"
        ? "The platform does not say whether the person chose a party. Update Session and generate its gateway configuration again."
        : "Only a signed-in person's page call has a chosen party.")
    },
    secrets: Object.freeze(Object.fromEntries(declared.secrets.flatMap(secret =>
      Object.hasOwn(host.secrets, secret) ? [[secret, host.secrets[secret]]] : []))),
    connections: configuredConnections(declared.connections, host, () => { connectionReads++ }),
    // Reaching the store does not mark the call. Each write reports its own outcome.
    store: Object.freeze(Object.fromEntries(declared.store.map(collection =>
      [collection, storeCollection(host.store!, collection, () => observeMutation())]))),
    signal,
    get deadline() { return deadline },
    timeLeft: () => Math.floor(remaining()),
    idempotencyKey,
    afterResponse: (pending: Promise<unknown>) => {
      pendingWork++
      work.push(Promise.resolve(pending)
        .finally(() => { pendingWork-- })
        .catch(error => log.error(exceptionMessage(host, "Work passed to afterResponse failed", error))))
    },
    callId,
    log,
    basePath: "/api/functions/" + name,
    version: digest === undefined ? "" : digest.slice(0, 12),
  })
  // The handler gets a fresh request: none of the call's credentials or the platform's headers,
  // and none of a host's own request object.
  let answer: Response
  let answerDeadline: Promise<unknown> | undefined
  let firstChunk: Uint8Array | undefined
  let started = false
  try {
    const invoke = async () => {
      const body = request.body === null ? undefined : await readBody(request.body, host.limits.bodyBytes, expiresAt, ended, request.signal)
      if (typeof body === "string") return body
      if (request.signal.aborted) return "aborted" as const
      const copy = new Request(request.url, {
        method: request.method, headers: handlerHeaders(request.headers, caller.kind === "person", publicCall), body: body?.stream(),
        duplex: "half", signal,
      } as RequestInit)
      const ctx = makeContext()
      if (performance.now() >= expiresAt) return "ended" as const
      started = true
      return runHandler(dispatch, () => {
        const atReturn = (response: Response) => ({
          response, activityAtResponse: writeActivity(), outcomeAtResponse: outcomeUnknown(),
        })
        const response = handler(copy, ctx)
        // For a synchronous handler, take the snapshot before an eager pull can run.
        return response instanceof Response ? atReturn(response) : Promise.resolve(response).then(atReturn)
      })
    }
    const handled = await Promise.race([invoke(), ended])
    if (handled === "ended") {
      log.error("The function did not answer by the call's deadline.")
      answer = timeoutAnswer()
    } else if (handled === "aborted") {
      answer = notStarted(request)
    } else if (handled === "body-too-large") {
      answer = problem(413, "body-too-large", "Function body too large", "The request body exceeds the function limit.", visitorId, false)
    } else if (failedSwap !== undefined) {
      if (handled.response instanceof Response) void handled.response.body?.cancel().catch(() => undefined)
      answer = swapAnswer(failedSwap)
    } else {
      const { response: result, activityAtResponse, outcomeAtResponse } = handled
      if (!(result instanceof Response)) throw new TypeError("The handler did not return a Response.")
      if (result.status >= 400) {
        // An error stream can start more work before its body ends.
        const length = result.headers.get("content-length")
        const oversized = length !== null && /^[0-9]+$/u.test(length) && Number(length) > host.limits.bodyBytes
        const rateLimited = result.status === 429
        const stream = result.body
        let body: Blob | null | undefined
        if (oversized || rateLimited && outcomeAtResponse) {
          void stream?.cancel().catch(() => undefined)
        } else if (stream === null) {
          body = null
        } else {
          // The handler gets advance notice, but its error body has the full first-byte budget.
          const buffered = await runHandler(dispatch, () => readBody(stream, host.limits.bodyBytes, expiresAt, ended, request.signal))
            .catch(() => undefined)
          if (buffered === "ended" || remaining() === 0) answerEnded = request.signal.aborted ? "caller-gone" : "timeout"
          else if (buffered instanceof Blob && !request.signal.aborted) body = buffered
        }
        const unknown = outcomeAtResponse || outcomeUnknown()
        if (body === undefined || writeActivity() !== activityAtResponse || rateLimited && unknown) {
          answer = unknownErrorAnswer(result.headers)
        } else {
          answerDeadline = ended
          answer = new Response(body,
            { status: result.status, statusText: result.statusText,
              headers: answerHeaders(result.headers, visitorId, unknown) })
        }
      } else {
        answer = new Response(result.body,
          { status: result.status, statusText: result.statusText, headers: answerHeaders(result.headers, visitorId) })
        const { stream, timeoutSeconds } = host.limits
        if (stream !== undefined) {
          const first = await runHandler(dispatch, () => firstAnswerChunk(answer.body, expiresAt, ended, request.signal, log, host))
          if (first === "ended") {
            log.error("The function did not answer by the call's deadline.")
            answer = timeoutAnswer()
          } else if (request.signal.aborted) {
            // No host read will follow a disconnect while waiting for the first chunk.
            answer = new Response(null, answer)
          } else {
            firstChunk = first
            if (!answer.headers.has("x-accel-buffering")) answer.headers.set("x-accel-buffering", "no")
            // Both deadlines run from admission. Keep the time already spent reaching the host and uploading.
            for (const timer of timers) clearTimeout(timer)
            expiresAt += (stream.maximumSeconds - timeoutSeconds) * 1_000
            deadline = new Date(Date.now() + remaining())
            timers = schedule(stream.maximumSeconds)
          }
        }
        if (answer.status < 400) answerDeadline = ended
      }
    }
  } catch (error) {
    if (!started && request.signal.aborted) {
      answer = notStarted(request)
    } else if (failedSwap !== undefined) {
      answer = swapAnswer(failedSwap)
    } else if (error instanceof FunctionProblem) {
      try {
        // JSON hooks can start requests or register work. Run them in the handler's
        // tracking context and finish encoding before choosing the outcome.
        const encodeProblem = () => {
          const { code, detail, status: requestedStatus } = error
          if (!Number.isInteger(requestedStatus)) throw new TypeError("The function problem needs an HTTP status.")
          const { type, title, traceId: _traceId, status: _status, code: _code, outcomeUnknown: declaredOutcome,
            detail: _detail, toJSON: _toJSON, ...extras } = error.extras
          const scrub = diagnosticScrubber(host)
          const safeCode = scrub(code) === code ? code : "function.failed"
          const safeType = typeof type === "string" && scrub(type) === type
            ? type : problemType + safeCode.replace(/^function[.]/u, "")
          const body = JSON.stringify({
            __proto__: null, ...scrubProblemFields(extras, scrub), type: safeType,
            title: typeof title === "string" ? scrub(title) : "Function refused", code: safeCode,
            ...(typeof detail === "string" && { detail: scrub(detail) }), traceId: visitorId,
          })
          return { body, requestedStatus, declaredOutcome }
        }
        const { body, requestedStatus, declaredOutcome } = outboundTracking === undefined
          ? encodeProblem() : outboundTracking.context.run(dispatch, encodeProblem)
        const unknown = declaredOutcome === false
          ? unresolvedEffect()
          : declaredOutcome === true || outcomeUnknown()
        const status = requestedStatus === 429 && unknown ? 503 : requestedStatus
        // Append the binding's fields without running the author's JSON hooks again.
        const finalBody = new Blob([body.slice(0, -1) + ',"status":' + status + ',"outcomeUnknown":' + unknown + "}"])
        if (finalBody.size > host.limits.bodyBytes) {
          answer = unknownErrorAnswer()
        } else {
          const headers = answerHeaders(new Headers({ "content-type": "application/problem+json" }), visitorId, unknown)
          if (status >= 400 && declaredOutcome === false && !unknown) headers.set(functionOutcomeHeader, "not-written")
          answer = new Response(finalBody, { status, headers })
          if (status !== requestedStatus) log.warn("The function returned 429 with an unknown outcome. The answer status was changed to 503.")
        }
      } catch {
        log.error("The function problem could not be encoded as JSON.")
        answer = failureAnswer(500, "failed", "Function failed", "The function failed.")
      }
    } else if (early.signal.aborted && early.signal.reason?.name === "TimeoutError") {
      answer = timeoutAnswer()
    } else {
      const product = error instanceof RegistryError ? failedProducts.get(error) : undefined
      const mapped = product !== undefined && error instanceof RegistryError ? productAnswer(error, product) : undefined
      if (mapped !== undefined) {
        answer = mapped
      } else {
        const detail = publicCall ? undefined : developmentException(host, error, "message")
        const stack = publicCall ? undefined : developmentException(host, error, "stack")
        log.error(detail ? "The function failed: " + detail : "The function failed.")
        answer = failureAnswer(500, "failed", "Function failed", detail ?? "The function failed.",
          undefined, stack === undefined ? {} : { stack })
      }
    }
  } finally {
    outboundTracking?.active.delete(dispatch)
  }
  // The call ends after the answer body and afterResponse work settle, or at the deadline.
  if (request.signal.aborted) answerEnded ??= "caller-gone"
  let sent!: (cause: AnswerEnd) => void
  const answerSent = new Promise<void>(resolve => {
    sent = cause => {
      answerEnded ??= cause
      resolve()
    }
  })
  const body = answer.body === null ? null : trackAnswerBody(answer.body, host, log, {
    caller: request.signal, early, sent, ended: answerDeadline, expiresAt, first: firstChunk,
  })
  if (body === null) sent("completed")
  const final = new Response(body, { status: answer.status, statusText: answer.statusText, headers: answer.headers })
  const settled = (async () => {
    await answerSent
    // Work may pass more work to afterResponse while it runs.
    for (let done = 0; done < work.length;) {
      const batch = work.slice(done)
      done = work.length
      await Promise.all(batch)
    }
  })()
  void Promise.race([settled, ended]).then(async () => {
    const status = publicCall && host.publicResponseStatus !== undefined
      ? await Promise.race([host.publicResponseStatus, ended.then(() => final.status)]).catch(() => 500)
      : final.status
    for (const timer of timers) clearTimeout(timer)
    early.abort(new DOMException("The call has ended.", "AbortError"))
    if (pass !== null) await releasePass(name, callId, pass, host, status, answerEnded ?? "timeout", publicCall, productRefused)
  })
  return publicCall ? protectPublicAnswer(final) : final
}

/**
 * Defines the function service.yaml declares under this name. The handler gets the request as
 * its caller sent it, without credentials, and a context; it answers with a Response.
 */
export function defineFunction<N extends FunctionName>(
  name: N,
  handler: (request: Request, ctx: FunctionContext<N>) => Response | Promise<Response>,
): FunctionModule {
  const declared = (declaredFunctions as Readonly<Record<string, DeclaredFunction>>)[name]
  if (typeof name !== "string" || !Object.hasOwn(declaredFunctions, name) || declared === undefined) {
    throw new TypeError("service.yaml declares no function " + JSON.stringify(name) + ".")
  }
  const serve = handler as unknown as Handler
  return Object.freeze({
    name,
    handle: (request: Request, host: HostCall) => serveCall(name, declared, serve, request, host),
    notStarted,
    async releaseNotStarted(request: Request, host: HostCall, status = 503) {
      const callId = request.headers.get(functionCallHeaders.id)
      const pass = request.headers.get(functionCallHeaders.pass)
      if (callId !== null && callIdPattern.test(callId) && pass !== null && passPattern.test(pass)) {
        await releasePass(name, callId, pass, host, status, request.signal.aborted ? "caller-gone" : "completed", declared.public)
      }
    },
  })
}
registerFunctionBinding(defineFunction)
`

export function generatePreviewFunctionBinding(settings: PreviewBindingSettings): string {
  const products = [...(settings.products ?? [])]
  if (products.some(product => !Object.hasOwn(productClients, product))
    || new Set(products).size !== products.length) {
    throw new Error('A preview function binding requires distinct generated products.')
  }
  const functions = Object.entries(settings.functions ?? {})
  const fixedReferences = new Map<string, string>()
  const table = functions.map(([name, { page, public: publicCall = false, products: declared, serviceProducts = {}, secrets = [], connections = [], store = [] }]) => {
    if (!functionIdPattern.test(name)) throw new Error('Invalid preview function ID.')
    const connectionNames = new Set<string>()
    const declaredConnections = connections.map(({ name: connection, kind }) => {
      if (typeof connection !== 'string' || !connectionNamePattern.test(connection)) {
        throw new Error('Function ' + name + ' has an invalid connection name.')
      }
      if (kind !== 'postgres' && kind !== 'tcp') {
        throw new Error('Function ' + name + ' connection ' + connection + ' must be postgres or tcp.')
      }
      if (connectionNames.has(connection)) throw new Error('Function ' + name + ' lists connection ' + connection + ' twice.')
      connectionNames.add(connection)
      return { name: connection, kind }
    })
    // Collection names follow the rule the binding's storeCollection applies.
    const declaredStore = [...store]
    for (const [index, collection] of declaredStore.entries()) {
      if (typeof collection !== 'string' || !collectionName.test(collection)) {
        throw new Error('Function ' + name + ' has an invalid store collection name.')
      }
      if (declaredStore.indexOf(collection) !== index) throw new Error('Function ' + name + ' lists store collection ' + collection + ' twice.')
    }
    const entries = Object.entries(declared)
    if (!page && entries.length > 0) {
      throw new Error('Function ' + name + ' has no person caller, so it declares no products to act on as its caller.')
    }
    if (publicCall && (page || Object.values(serviceProducts).length === 0
      || Object.values(serviceProducts).some(kind => kind !== 'breg' && kind !== 'booking'))) {
      throw new Error('Public function ' + name + ' needs service authority for BReg or Booking only.')
    }
    const clientsFor = (projects: Array<[string, string]>) => {
      const members = new Set<string>()
      return Object.fromEntries(projects.map(([reference, kind]) => {
        if (!functionIdPattern.test(reference)) throw new Error('Invalid product reference ' + JSON.stringify(reference) + '.')
        const register = Object.hasOwn(settings.registers, reference) ? settings.registers[reference] : undefined
        let member: string
        let client: string
        if (kind === 'breg' || kind === 'adapter') {
          if (register?.kind !== kind) throw new Error('Function ' + name + ' names an unknown ' + kind + ' project: ' + reference + '.')
          client = register.member
          member = kind === 'adapter' ? 'adapter' : client
        } else {
          if (!products.includes(kind) || register !== undefined) {
            throw new Error('Function ' + name + ' declares a ' + kind + ' product. Generate the binding with that product.')
          }
          client = productField(kind)
          // A service can have several Evidence and several Flow projects, each with its own member.
          if (kind === 'evidence' || kind === 'flow') {
            member = reference.replace(/-+([a-z0-9_])/gu, (_, letter: string) => letter.toUpperCase()).replace(/-+$/u, '')
          } else {
            const previous = fixedReferences.get(kind)
            if (previous !== undefined && previous !== reference) {
              throw new Error('The preview binding serves one ' + kind + ' product, ' + previous + ', not ' + reference + '.')
            }
            fixedReferences.set(kind, reference)
            member = client
          }
        }
        if (members.has(member)) throw new Error('Function ' + name + ' uses the member ' + member + ' more than once.')
        members.add(member)
        return [reference, { kind, member, client }] as const
      }))
    }
    return '  ' + JSON.stringify(name) + ': ' + JSON.stringify({
      page, public: publicCall, products: clientsFor(entries), serviceProducts: clientsFor(Object.entries(serviceProducts)), secrets,
      connections: declaredConnections, store: declaredStore,
    }) + ','
  })
  return [
    'import { RegistryError, functionCallHeaders, functionDoorHeaders, functionOutcomeHeader, hasUnknownFunctionOutcome, markFunctionCallEnded } from ' + JSON.stringify(packageName + '/core'),
    'import { deriveFunctionKey, functionCallerKey, FunctionProblem, registerFunctionBinding, storeCollection, type ChosenParty, type FunctionModule, type HostCall, type HostConnection, type PostgresConnection, type StoreCollection, type TcpConnection } from ' + JSON.stringify(packageName + '/functions'),
    'export { FunctionProblem }',
    'export type { FunctionModule, HostCall, HostConnection }',
    '',
    '// The functions service.yaml declares and the clients they get, keyed by authored product reference.',
    'const declaredFunctions = {',
    ...table,
    '} as const',
    'type Product = { readonly kind: string; readonly member: string; readonly client: keyof RegistryServerClient }',
    'type DeclaredFunction = { readonly page: boolean; readonly public: boolean; readonly products: Readonly<Record<string, Product>>; readonly serviceProducts: Readonly<Record<string, Product>>; readonly secrets: readonly string[];',
    '  readonly connections: readonly { readonly name: string; readonly kind: HostConnection["kind"] }[]; readonly store: readonly string[] }',
    'export type FunctionName = keyof typeof declaredFunctions',
    'type Declared<N extends FunctionName> = (typeof declaredFunctions)[N]',
    'type ClientOf<P> = P extends Product ? RegistryServerClient[P["client"]] : never',
    'type MemberOf<P> = P extends Product ? P["member"] : never',
    '/** One client per product the function declares, acting as the person who called. */',
    'export type CallerClients<N extends FunctionName> = {',
    '  readonly [P in keyof Declared<N>["products"] as MemberOf<Declared<N>["products"][P]>]: ClientOf<Declared<N>["products"][P]>',
    '}',
    '/** One client per product the function reaches under its service identity. */',
    'export type ServiceClients<N extends FunctionName> = {',
    '  readonly [P in keyof Declared<N>["serviceProducts"] as MemberOf<Declared<N>["serviceProducts"][P]>]: ClientOf<Declared<N>["serviceProducts"][P]>',
    '}',
    '',
    'function callerClient(kind: string, client: keyof RegistryServerClient, transport: Transport, baseUrl: string): unknown {',
    ...(Object.values(settings.registers).some(register => register.kind === 'breg') ? [
      '  if (kind === "breg") return serverBregMembers(transport, { baseUrl })[client as keyof ReturnType<typeof serverBregMembers>]',
    ] : []),
    ...(Object.values(settings.registers).some(register => register.kind === 'adapter') ? [
      '  if (kind === "adapter") return serverRegisterMembers(transport, { baseUrl, token: () => "" })[client as keyof ReturnType<typeof serverRegisterMembers>]',
    ] : []),
    '  return serverProducts(transport)[client as keyof ReturnType<typeof serverProducts>]',
    '}',
    functionBindingRuntime,
  ].join('\n')
}

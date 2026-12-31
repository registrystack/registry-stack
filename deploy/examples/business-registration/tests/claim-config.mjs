import { createHash } from 'node:crypto'
import { readFile, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { isDeepStrictEqual } from 'node:util'

export const claimantIssuer = 'https://claimant.reference.test:9543'
export const claimantPageClient = 'business-claimant-pages'
export const claimantExchangeClient = 'business-claimant'
export const claimServiceClient = 'register-business-functions-claim-service'
export const claimServiceProfile = 'business-claim-service'
export const claimServiceScope = 'registry:business:claim'
export const proofReaderClient = 'business-claim-proof-reader'
export const proofReaderRole = 'claim-proof-reader'
export const proofReaderScope = 'registry:business:claim-proof-read'
export const stewardClient = 'business-claim-steward'

export function applyClaimSession(session) {
  const businesses = session.modules.find(module => module.id === 'businesses')
  businesses.signIns.push(claimantExchangeClient)
  session.pages.push({
    prefix: '/claim/', signIn: claimantExchangeClient, upstream: { cluster: 'claim-pages', prefixRewrite: '/' },
  })
  session.signIns[claimantExchangeClient] = {
    roles: ['claimant'],
    clientId: claimantPageClient, clientSecretRef: 'secret:file/claimant-provider-client', scopes: [],
    identityProvider: {
      id: claimantIssuer, authorization: claimantIssuer + '/authorize',
      token: claimantIssuer + '/token', jwks: claimantIssuer + '/jwks',
    },
    productTokens: {
      clientId: claimantExchangeClient, signingKeyRef: 'secret:file/claimant-exchange.jwk', scopes: [],
    },
  }
  session.functions.entries['claim-business'] = {
    prefix: '/api/functions/claim-business', callers: { page: { signIns: [claimantExchangeClient], roles: ['claimant'] } },
  }
}

// The identity generator provisions the exchange client with roles: [] while
// ThunderID 1.0.3 does not enforce exchange grants and the client-bound
// claimant profile stays out of product facts. Attach the claimant page role to
// the exchange client entry for the function generator without registering it
// as a native login.
export function issuerService(declaration) {
  const claimant = declaration.roles.claimant
  if (claimant?.actorKind !== 'human' ||
      JSON.stringify(claimant.accessProfiles) !== JSON.stringify({ breg: ['business-claimant'] })) {
    throw new Error('The claimant role must bind only the client-bound human BReg profile.')
  }
  const page = declaration.functions['claim-business'].callers.page
  if (JSON.stringify(page.roles) !== JSON.stringify(['claimant'])) {
    throw new Error('Only the claimant role may call claim-business from a page.')
  }
  // The issuer only provisions the service identity. The real declaration
  // keeps the page caller and its role for rstack service session-functions.
  const projection = structuredClone(declaration)
  delete projection.functions['claim-business'].callers.page
  delete projection.roles.claimant
  return projection
}

const digest = value => 'sha256:' + createHash('sha256').update(value).digest('hex')

export function claimFunctionIdentity(receipt, runtime, issuerRuntime, declaration, projected, parse) {
  const session = parse(runtime)
  const signIn = session.signIns[claimantExchangeClient]
  const exchange = receipt.sessionExchangeClients?.[claimantExchangeClient]
  if (receipt.inputs.service.digest !== digest(projected) ||
      JSON.stringify(parse(projected)) !== JSON.stringify(issuerService(parse(declaration)))) {
    throw new Error('The issuer receipt must bind the native identity projection of the exact service.')
  }
  if (JSON.stringify(signIn.roles) !== JSON.stringify(['claimant']) ||
      receipt.sessionApps[signIn.clientId] || receipt.clients[signIn.clientId] ||
      receipt.clients[claimantExchangeClient]?.signingKeyRef !== signIn.productTokens.signingKeyRef ||
      !exchange || !Array.isArray(exchange.roles) || exchange.roles.length !== 0 ||
      JSON.stringify(exchange.audiences) !== JSON.stringify([session.personAudience])) {
    throw new Error('Generated identities do not match the claimant exchange.')
  }
  // Only the claimant page role differs between this fixture's generated
  // issuer settings and its serving file. Check both before binding the file.
  const expected = parse(issuerRuntime)
  const external = expected.signIns[claimantExchangeClient]
  if (receipt.inputs.sessionRuntime.digest !== digest(issuerRuntime) || !isDeepStrictEqual(external.roles, [])) {
    throw new Error('The receipt must bind the exact issuer Session projection.')
  }
  external.roles = signIn.roles
  if (!isDeepStrictEqual(expected, session)) throw new Error('The serving file differs from its Session projection.')
  return {
    ...receipt,
    inputs: {
      ...receipt.inputs,
      service: { ...receipt.inputs.service, digest: digest(declaration) },
      sessionRuntime: { ...receipt.inputs.sessionRuntime, digest: digest(runtime) },
    },
    sessionExchangeClients: {
      ...receipt.sessionExchangeClients,
      [claimantExchangeClient]: { ...exchange, roles: signIn.roles },
    },
  }
}

export function registrarOnly(service) {
  delete service.functions['claim-business']
  delete service.roles.claimant
  delete service.roles['claim-service']
}

export function registrarDocument(service) {
  service.deleteIn(['functions', 'claim-business'])
  service.deleteIn(['roles', 'claimant'])
  service.deleteIn(['roles', 'claim-service'])
  return service
}

// Keep the assets in a staged registrar fixture aligned with its function declaration.
export async function removeClaimAssets(preview) {
  const pageFile = join(preview, 'web', 'src', 'page.ts')
  const templateFile = join(preview, 'web', 'public', 'index.html')
  const [page, template] = await Promise.all([readFile(pageFile, 'utf8'), readFile(templateFile, 'utf8')])
  const boundary = page.indexOf('\n// The mount and preview query select the view.')
  const registrarTemplate = template.replace(/^    <template id="claimant-view">\n[\s\S]*?^    <\/template>\n/mu, '')
  if (boundary < 1 || registrarTemplate === template) {
    throw new Error('The business example claimant assets no longer match the registrar fixture.')
  }
  await writeFile(pageFile, page.slice(0, boundary))
  await writeFile(templateFile, registrarTemplate)
  await rm(join(preview, 'functions', 'claim-business'), { recursive: true })
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [yamlPath, preview, mode] = process.argv.slice(2)
  const { parseDocument } = await import(pathToFileURL(yamlPath))
  const serviceFile = join(preview, 'service.yaml')
  const service = parseDocument(await readFile(serviceFile, 'utf8'))
  if (service.errors.length) throw new Error('The preview service declaration is not valid YAML.')
  const registryFile = join(preview, 'project', 'registry.yaml')
  if (mode === '--claim') {
    service.setIn(['roles', 'claim-steward-fixture'], {
      actorKind: 'human', accessProfiles: { breg: ['business-claim-steward'] },
    })
    service.setIn(['roles', proofReaderRole], {
      actorKind: 'service', claims: ['registry_office'], accessProfiles: { breg: [proofReaderClient] },
    })
    const registry = parseDocument(await readFile(registryFile, 'utf8'))
    if (registry.errors.length) throw new Error('The preview registry declaration is not valid YAML.')
    registry.setIn(['accessProfiles', proofReaderClient], {
      actorKind: 'service', requesterClients: [proofReaderClient], principalClaim: 'sub',
      requiredScopes: [proofReaderScope],
      permissions: { records: [{
        recordType: 'business', operations: ['lookup'],
        rowBoundaries: [{ field: 'registering-office', claim: 'registry_office', operator: 'equals' }],
        lookups: [{ selector: 'registration-number', valueOrigin: 'request' }],
      }] },
    })
    await writeFile(registryFile, String(registry))
    await writeFile(serviceFile, String(service))
  } else if (service.hasIn(['functions', 'claim-business'])) {
    const registry = parseDocument(await readFile(registryFile, 'utf8'))
    if (registry.errors.length) throw new Error('The preview registry declaration is not valid YAML.')
    for (const profile of [claimServiceProfile, 'business-claimant', 'business-claim-steward']) {
      registry.deleteIn(['accessProfiles', profile])
    }
    for (const action of ['claim-business', 'issue-business-claim-proof', 'deactivate-business-claim']) {
      registry.deleteIn(['actions', action])
    }
    registry.deleteIn(['recordTypes', 'business-claim-membership'])
    registry.deleteIn(['recordTypes', 'business', 'lookups'])
    registry.setIn(['recordTypes', 'business', 'mutationMode'], 'create-only')
    const fields = registry.getIn(['recordTypes', 'business', 'fields'])
    fields.items = fields.items.filter(field => !['claimed', 'claim-proof'].includes(field.get('id')))
    await removeClaimAssets(preview)
    await writeFile(registryFile, String(registry))
    await writeFile(serviceFile, registrarDocument(service).toString({ flowCollectionPadding: false }))
    const devFile = join(preview, 'dev.yaml')
    const dev = parseDocument(await readFile(devFile, 'utf8'))
    if (dev.errors.length) throw new Error('The preview dev declaration is not valid YAML.')
    dev.deleteIn(['people', claimantExchangeClient])
    if (dev.hasIn(['preview', 'actors'])) dev.deleteIn(['preview', 'actors', claimantExchangeClient])
    await writeFile(devFile, String(dev))
  }
}

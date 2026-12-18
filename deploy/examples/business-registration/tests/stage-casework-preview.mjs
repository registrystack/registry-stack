// The Casework profile's preview: the registrar declaration plus one function that reads a
// business Record as the registrar who called and opens a Casework Review request for it, in
// one signed call. The function reaches Casework only under its own intake role, whose single
// grant is Casework's requester profile, and Casework trusts that role's generated client as
// one producer for business Records. The shared preview example stays unchanged; this runs on
// the disposable copy the runner exports.
import { cp, mkdir, readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

export const reviewFunction = 'open-business-review'
export const intakeRole = 'intake'
// The identity generator names a function's service client <service>-functions-<role>.
export const intakeClient = `register-business-functions-${intakeRole}`
export const intakeProducer = 'business-intake'

const standalone = new URL('../../../../products/casework/examples/standalone-decision/casework.yaml', import.meta.url)
const functionSource = new URL(`../casework/functions/${reviewFunction}/index.ts`, import.meta.url)

// The project with the intake producer added: business Records, under the decision policy.
export function withIntakeProducer(project, { issuer, subject }) {
  return {
    ...project,
    trustedProducers: {
      ...project.trustedProducers,
      [intakeProducer]: {
        profile: 'requester', issuer, subject, sourceNamespaces: ['businesses'], reviewPolicies: ['decision'],
        retention: { receiptRetentionDays: 30 },
      },
    },
  }
}

// The Casework profile's own roles: staff and administrators sign in, and the standalone
// fixture requester seeds one task.
export const caseworkRoles = {
  'casework-staff': { actorKind: 'human', accessProfiles: { casework: ['staff'] } },
  'casework-administrator': { actorKind: 'human', accessProfiles: { casework: ['administrator'] } },
  'casework-requester': { actorKind: 'service', accessProfiles: { casework: ['requester'] } },
}

export async function stageCaseworkPreview(parse, stringify, preview, issuer) {
  const servicePath = join(preview, 'service.yaml')
  const service = parse(await readFile(servicePath, 'utf8'))
  if (!service.functions?.['register-business'] || service.functions['claim-business']) {
    throw new Error('Stage the registrar declaration before the review function.')
  }
  service.products.casework = { path: 'casework' }
  service.functions[reviewFunction] = {
    asCaller: ['businesses'],
    asService: { role: intakeRole, products: ['casework'] },
    callers: { page: { roles: ['registrar'] } },
  }
  Object.assign(service.roles, caseworkRoles, {
    [intakeRole]: { actorKind: 'service', accessProfiles: { casework: ['requester'] } },
  })
  // The bundle's project names the issuer the deployment uses. The runner replaces the
  // subject with the generated client's once the issuer exists.
  const project = withIntakeProducer(parse(await readFile(standalone, 'utf8')), { issuer, subject: intakeClient })
  await mkdir(join(preview, 'casework'))
  await writeFile(join(preview, 'casework', 'casework.yaml'), stringify(project))
  await mkdir(join(preview, 'functions', reviewFunction))
  await cp(functionSource, join(preview, 'functions', reviewFunction, 'index.ts'))

  const devPath = join(preview, 'dev.yaml')
  const dev = parse(await readFile(devPath, 'utf8'))
  dev.audiences.casework = 'urn:example:standalone-decision'
  await writeFile(devPath, stringify(dev))
  await writeFile(servicePath, stringify(service))
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [yamlPath, preview, ...extra] = process.argv.slice(2)
  if (!yamlPath || !preview || extra.length) throw new Error('Pass the YAML module and the preview directory.')
  const { parse, stringify } = await import(pathToFileURL(yamlPath))
  await stageCaseworkPreview(parse, stringify, preview, 'https://identity.reference.test:9443')
}

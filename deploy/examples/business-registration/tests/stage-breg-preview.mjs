import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { stageStreamFunctions } from './service-bundle.mjs'

const [yaml, preview, config, claim] = process.argv.slice(2)
const { parse, stringify } = await import(pathToFileURL(yaml))
const servicePath = join(preview, 'service.yaml')
const service = parse(readFileSync(servicePath, 'utf8'))
const registration = service.functions['register-business']
const timeoutSeconds = 22
registration.limits = { ...registration.limits, timeoutSeconds }

const codePath = join(preview, 'functions/register-business/index.ts')
let source = readFileSync(codePath, 'utf8')
const handler = "defineFunction('register-business', async (request, ctx) => {"
if (!source.includes(handler)) throw new Error('The registration function entry has changed.')
source = source.replace(handler, handler + `
  const probePath = '/api/functions/register-business/__reference-timeout/'
  const requestPath = new URL(request.url).pathname
  if (requestPath === probePath + 'near' || requestPath === probePath + 'late') {
    const near = requestPath === probePath + 'near'
    await new Promise(resolve => setTimeout(resolve, ${timeoutSeconds} * 1000 + (near ? -2500 : 3000)))
    return Response.json({ answered: near ? 'near' : 'late' })
  }`)

if (claim !== '--claim') {
  // Both local and candidate exports bundle the driver from the disposable preview's lock.
  const pkgPath = join(preview, 'package.json')
  const lockPath = join(preview, 'package-lock.json')
  const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'))
  const lock = JSON.parse(readFileSync(lockPath, 'utf8'))
  const recipe = JSON.parse(readFileSync(new URL('../package-lock.json', import.meta.url), 'utf8'))
  const driver = recipe.packages['node_modules/postgres']
  delete driver.dev
  pkg.dependencies.postgres = driver.version
  lock.packages[''].dependencies.postgres = driver.version
  lock.packages['node_modules/postgres'] = driver
  writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + '\n')
  writeFileSync(lockPath, JSON.stringify(lock, null, 2) + '\n')

  const migrations = 'migrations/ledger'
  // A service store beside a provided connection named store: each gets its own database.
  service.connections = { ledger: { kind: 'postgres', migrations }, store: { kind: 'postgres' } }
  service.store = { collections: ['notes'] }
  registration.connections = ['ledger', 'store']
  registration.store = ['notes']
  mkdirSync(join(preview, migrations), { recursive: true })
  writeFileSync(join(preview, migrations, '0001_registration_markers.sql'),
    'CREATE TABLE public.registration_markers (record_id uuid PRIMARY KEY);\n')

  // Replaying the same BReg attempt returns the same Record, even after a failed ledger write.
  const success = 'return { recordId }'
  if (!source.includes(success)) throw new Error('The registration result has changed.')
  source = "import postgres from 'postgres'\n" + source.replace(success, `const sql = postgres(ctx.connections.ledger)
      try {
        await sql\`INSERT INTO public.registration_markers (record_id) VALUES (\${recordId}) ON CONFLICT (record_id) DO NOTHING\`
      } finally {
        await sql.end()
      }
      await ctx.store.notes.put(recordId, { recordId }, { ifAbsent: true })
      ${success}`)
  // The door proof reads the entry back across a replaced host, with the store connection's database.
  source = source.replace(handler, handler + `
  const storeProbe = '/api/functions/register-business/__reference-store/'
  if (new URL(request.url).pathname.startsWith(storeProbe)) {
    const store = postgres(ctx.connections.store)
    try {
      const [{ database }] = await store\`SELECT current_database() AS database\`
      const entry = await ctx.store.notes.get(new URL(request.url).pathname.slice(storeProbe.length))
      return Response.json({ entry, connection: database })
    } finally {
      await store.end()
    }
  }`)

  const mapping = parse(readFileSync(new URL('../connections.yaml', import.meta.url), 'utf8'))
  mapping.connections.ledger = { provided: true }
  mapping.connections.store = { provided: true }
  mkdirSync(config, { recursive: true })
  writeFileSync(join(config, 'connections.yaml'), stringify(mapping))
  await stageStreamFunctions(preview, service)
}

writeFileSync(servicePath, stringify(service))
writeFileSync(codePath, source)

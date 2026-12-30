import { Transport } from '../../core.ts'
import { Client as DocumentGeneration } from '../../generated/document-generation.ts'
import { Client as EvidenceOid4vci } from '../../generated/evidence-oid4vci.ts'
import { Client as Notifications } from '../../generated/notifications.ts'
import { withRegistryMetadata } from '../../tasks/registry.ts'

const baseUrl = 'https://registry.example.test'
const clients = {
  documentGeneration: () => new DocumentGeneration(new Transport({ baseUrl })),
  evidenceOid4vci: () => new EvidenceOid4vci(new Transport({ baseUrl })),
  notifications: () => new Notifications(new Transport({ baseUrl })),
  registryMetadata: () => withRegistryMetadata({ register: {}, scoped: new Transport({ baseUrl }) }, {}),
}

for (const [name, create] of Object.entries(clients)) {
  Deno.test(`the ${name} server client constructs in Deno and refuses in a page`, () => {
    create()
    Object.defineProperty(globalThis, 'document', { value: {}, configurable: true })
    try {
      create()
    } catch (error) {
      if (error instanceof TypeError && /server/u.test(error.message)) return
      throw error
    } finally {
      Reflect.deleteProperty(globalThis, 'document')
    }
    throw new Error('the client constructed where a document exists')
  })
}

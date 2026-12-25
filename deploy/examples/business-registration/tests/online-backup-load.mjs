// File applications in BReg without a pause until the file `stop` appears in
// this directory, and record each accepted write as "MILLISECONDS RECORD_ID".
// It runs in the intake container. One refused write ends it with an error.
import { randomUUID } from 'node:crypto'
import { appendFileSync, existsSync } from 'node:fs'
import { call, token } from '/run/reference/intake.mjs'

const filing = await token('urn:example:applications', 'registry:applications:file')
async function client(number) {
  for (let count = 0; !existsSync('/run/load/stop'); count++) {
    const created = await call('file the application', 'http://127.0.0.1:8100/v1/records/applications?accessProfile=intake', filing, {
      method: 'POST', key: randomUUID(),
      body: { data: {
        applicantName: `Load ${number}-${count}`, benefitProgram: 'housing-support', requestedAmount: count,
        email: 'load@example.invalid', noticeAllowed: false,
      } },
    })
    appendFileSync('/run/load/writes', `${Date.now()} ${created.data.recordId}\n`)
  }
}
await Promise.all([1, 2].map(client))

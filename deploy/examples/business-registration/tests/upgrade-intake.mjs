// What a machine client does around a rehearsed upgrade. It runs in the intake
// container, where /run/reference/intake.mjs is the recipe's intake backend.
//
//   upgrade-intake.mjs start NAME [WORKFLOW_REVISION]
//     files the application of NAME and starts its run, with keys made from the
//     name. With the revision that the first start printed, it repeats that start.
import { call, start, token } from '/run/reference/intake.mjs'

const coordinator = 'http://127.0.0.1:8108'
const [command, name, revision] = process.argv.slice(2)
if (command === 'start') {
  const workflowRevision = revision ??
    (await call('read the workflow', coordinator + '/v1/workflows/reviewed-notice', await token('urn:example:coordinator', 'coordinator:start')))
      .workflowRevision
  const started = await start('Case ' + name, name + '@example.invalid', '300',
    { applicationKey: name + '-application', runKey: name + '-run', workflowRevision })
  console.log(JSON.stringify({ ...started, workflowRevision }))
} else {
  throw new Error('Pass start.')
}

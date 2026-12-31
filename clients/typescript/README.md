# `@registrystack/client`

Use this package by default for browser pages and edge functions. It also runs in
Node 24 and Deno with Fetch
and WebCrypto. The client runtime modules use erasable TypeScript and have no
runtime dependencies; the Node `registry-generate` CLI uses `yaml` to inspect
project manifests. The package and source generator require Node 24 or later. The browser build emits standard ES modules and declarations in
`dist/`.

Responses marked `Registry-Posture: development` set `answer.developmentPeer` to `true`.
Set `refuseDevelopmentPeer: true` to reject such answers with the `development-peer` reason.
The TypeScript client treats mapped IPv4 loopback addresses such as `::ffff:127.0.0.1` as non-loopback.
The Rust clients accept them as loopback.

Try the [standalone facility page](https://github.com/registrystack/registry-stack/tree/main/clients/typescript/examples/facility).
It uses generated bindings and scripted replies to open one record, request a
correction and print the registered address before and after application.

## Call a product

One generated file per service holds the two entry points. A service has named Base Registry Engine (BReg) registers and shared products. The
examples in `generated/services/` are a facility register with Documents,
Casework and Evidence, one with every product, and one with two registers.
The BReg and service examples under `@registrystack/client/products/...` are
generated from this repository's sample registers. Use them as examples when
generating clients for your own registers.

After you [generate a service](#generate-a-service), call `createRegistryClient` in a page. It takes no token. The page's session
part signs each call:

```ts
import { createRegistryClient } from './service.ts'

const registry = createRegistryClient({ baseUrl: '/registry' })

const answer = await registry.facility.list('facility', { accessProfile: 'facility-reader', limit: 25 })
console.log(answer.items)
await registry.casework.call('describeCasework')
```

In a function, a script or a back end, call `createRegistryServerClient`. It
requires a token:

```ts
import { createRegistryServerClient } from './service.ts'

const registry = createRegistryServerClient({
  baseUrl: 'https://registry.example.org',
  token: () => session.currentAccessToken(),
  timeoutMs: 10_000,
})
```

Register methods live under their member names, even for a service with one register. Each installed
product's typed operation client is at `registry.<product>`, such as
`registry.casework.call(...)`. Every module of one service shares one transport,
so they share one gateway base URL, one token call per request, and the same deadlines.
A product module exports its `Client` class and types, and no factory. A
`Client` is built from a `Transport`.

Both entry points accept `registers.<member>.routePrefix` for the member's path under the gateway base. Products use the gateway base directly. Both entry points accept `registers.<member>.profile` as a default for routes with an
`accessProfile` query parameter. An explicit `accessProfile` on a call takes
precedence. Routes without that parameter receive no default. The default
reaches every route that takes the parameter. `list` and `read` refuse before
sending when a record type does not publish the default, and say so. Name a
profile on that call. `call()` sends the default, and the register decides. A
route whose `accessProfile` parameter is required refuses with a `TypeError`
before anything is sent when neither the call nor the client names a profile.
This holds for `call()`, `available`, `invoke`, `conditions`, `list` and `read`. See
[the service tests](tests/service.test.ts).

The server entry refuses to construct where `globalThis.document` exists, with a
`TypeError`. The page entry refuses a `token` member with a `TypeError`, and
keeps Notifications, Document Generation and OID4VCI server-only, in the type and at run time.
For a browser bundle, generate a service with page products only. The package
blocks direct imports of the three server products under the browser condition.

`createRegistryClient` and `createRegistryServerClient` have no audience
parameter yet.

The generated file attaches the task helpers. `registry.facility.proposals` uses the
first profile in the member's `authorProfiles` list. When you generate a standalone
client for a register with Proposals, declare at least one author profile. The
generator checks that each declared profile can start Proposals on at least one
Action and names the granted profiles if a check fails.

Service preview generation also builds the application exported by
`rstack dev export-preview` for deployment. When the checked preview plan
supplies no browser Proposal author, use `proposalsAs(profile)` with a profile
that can read Proposals.
Choose the profile explicitly. The helper omits `start` and keeps the existing
commands for reads, transitions and attachments. Returned Proposal links and
their conditions govern the link-driven commands. The local gateway or deployed
Session policy and BReg authorization still govern each request. A service
function can file under its declared service role.

When you install Document Store, `registry.documents` adds the document commands
and keeps the typed `call` and page methods.

When you install Casework, a page client adds `registry.casework.reviews`, the review task
commands for a staff page: the inbox, the next task, holdings, own decisions and supervision,
one task and its context, claim, release, delegate, assign, decide, ask, and the private draft. The
commands send no credential. A deployed Casework provider in session mode receives the
reviewer's Casework bearer and uses Session's private review door for live source reads.
An `rstack dev` actors preview uses its run-private review door for live source reads.
`registry.casework.call` stays as it was. A server client has no `reviews` member.
See [tasks/README.md](tasks/README.md).

### Preview Casework on its own

Show how many review policies a signed-in staff member can see. Use Node 24,
Docker and matching releases of `rstack`, `casework` and `caseworkctl`.
Install Registry Session with `rstack install session` and create the starter.

```sh
caseworkctl init ./casework --template standalone-decision
```

Work inside `./casework` from here on. Install the same release of
`@registrystack/client` here so the preview can find its build tools.
Create the service manifest.

```yaml
# manifest.yaml
public_services: [{id: reviews, title: Review decisions}]
```

Add these top-level keys to `service.yaml`. Keep the generated product and roles.

```yaml
# service.yaml
service: {manifest: manifest.yaml, publicService: reviews}
ui: {project: web, output: dist}
functions:
  inbox:
    asCaller: [casework]
    callers: {page: {roles: [staff]}}
```

In `dev.yaml`, replace `issuer` and add `preview`. Keep the audience and people.
Leave identities used by a binding or marked `clientCredentials: true` out of
`preview.actors`. They cannot sign in through the browser. The empty mapping
lets `staff` call the function without granting direct product routes.
The run issuer leaves the requester's fixed producer trust unchanged.

```yaml
# dev.yaml
issuer: run
preview: {page: /, actors: {staff: {}}}
```

Create these three files. The preview bundles the page as `/app.js` and
generates the route and server bindings.

```html
<!-- web/public/index.html -->
<!doctype html>
<title>Review policies</title>
<p>Loading review policies...</p>
<script type="module" src="/app.js"></script>
```

```ts
// web/src/page.ts
import { functions } from '../../generated/routes.js'

functions.attempt('inbox')({ method: 'GET' }).then(answer => {
  document.body.textContent = answer.ok
    ? `Visible review policies: ${answer.data}`
    : `Could not load review policies (${answer.status})`
})
```

```ts
// functions/inbox/index.ts
import { defineFunction } from '../../generated/server.js'

export default defineFunction('inbox', async (_request, ctx) => {
  const { data } = await ctx.asCaller.casework.call('listReviewPolicies')
  return Response.json(data.length)
})
```

Check the plan and build the preview offline.

```sh
rstack dev check .
rstack dev export-preview . --output ../preview-bundle
```

Run `rstack dev start .`, open the printed application URL and sign in as
`staff`. The starter shows `Visible review policies: 1`.

### Evidence OpenID4VP

Use the applicant credential to start a presentation session and read its
status. A separate client for Evidence uses its service credential to read the
received presentation. Wallet request objects, response submission, and verifier
metadata use the public routes.

```ts
import { Transport } from '@registrystack/client/core'
import { Client } from '@registrystack/client/products/evidence-oid4vp'

const verifier = new Client(new Transport({
  baseUrl: 'https://verifier.example.org',
  token: () => session.currentAccessToken(),
}))
const { data } = await verifier.call('createPresentationSession', { body: { policy: 'licence' } })
```

A valid OAuth error from `receiveWalletResponse` is available as
`RegistryError.oauthError`. A wallet error returned by `readPresentation`
includes its category in `RegistryError.problem`.

### Registry Discovery

Connect to a public index without a token. Search returns the complete bounded
result for the given filters. Apply your application's trust decision before
using a provider endpoint.

```ts
import { Transport } from '@registrystack/client/core'
import { Client } from '@registrystack/client/products/discovery'

const discovery = new Client(new Transport({ baseUrl: 'https://catalog.example.org' }))
const { data } = await discovery.call('getV1Services', {
  query: { evidenceType: ['urn:example:evidence:licence'] },
})
```

Use `getV1Participants` to browse published catalogue origins (standard DCAT 3
JSON-LD catalogs and Eclipse Dataspace Protocol `2025-1` connectors). Pin the
publication's `originId` and any publisher claim when selecting a service.
`participantId` is present only when a Dataspace Protocol connector publishes
`dspace:participantId`. For example, given a reviewed origin and record ID:

```ts
const catalog = await discovery.call('getV1Catalog', {
  query: { originId: [originId], recordId: [recordId] },
})
const { data: operations } = await discovery.call('getV1Operations', {
  query: { recordId },
})
const record = catalog.data.items[0]
if (!record || catalog.data.catalogRevision !== operations.catalogRevision ||
    record.originContentDigest !== operations.originContentDigest) {
  throw new Error('Refresh the selection before reviewing operations')
}
```

An empty list means no operator-approved OpenAPI contract is attached for this
record. Compare `contractUrl` and `openapiDigest` with your reviewed file
before relying on an operation, and check `serviceKind` before treating a
record as an ordinary HTTP API (`data-service`) rather than a Dataspace
Protocol connector (`dsp-connector`). Only the provider can authorize a
request.

### Registry Document Generation

Render requests carry no `Idempotency-Key`. Sealing requires a deployment that mounts
the seal route and a credential authorized for the document's seal.

```ts
import { Transport } from '@registrystack/client/core'
import { Client } from '@registrystack/client/products/document-generation'

const renderer = new Client(new Transport({
  baseUrl: 'https://document-generation.example.org',
  token: () => service.currentAccessToken(),
}))
const { data } = await renderer.call('postV1RenderByType', {
  path: { documentType: 'receipt' },
  body: { issuedAt: '2026-01-01T12:00:00Z', data: { reference: 'receipt-123' } },
  accept: 'application/pdf',
})
if ('bytes' in data) console.log(data.bytes.byteLength)
```

### Registry Flow

A page can start a flow and read the cases the signed-in person started.
Point the client at the Flow module on the page's own origin. Session supplies
the person's proof for each request and checks the sign-in.

```ts
const application = 'application-123'
const { data: started } = await registry.flow.call('startRun', {
  path: { flow: 'permit-renewal' },
  body: { application },
  idempotencyKey: application,
})
const { data: cases } = await registry.flow.call('listOwnRuns')
for (const item of cases.items) console.log(item.flow, item.run, item.state)
if (cases.nextCursor) {
  const next = await registry.flow.call('listOwnRuns', { query: { cursor: cases.nextCursor } })
  console.log(next.data.items)
}
const { data: current } = await registry.flow.call('getRun', { path: { run: started.run } })
console.log(current.flow, current.state)
```

A function starts a flow with its service role. Flow takes no token of a person,
and learns from Session which signed-in person called the function. The client
is `asService.flow` when the service has one Flow project. With several, each
has the name of its project, such as `asService.importPermit`.

```ts
const application = 'application-123'
const { data } = await asService.flow.call('startRun', {
  path: { flow: 'permit-renewal' },
  body: { application },
  idempotencyKey: application,
})
console.log(data.run)
```

Give the `idempotencyKey` yourself. A repeated call with the same key finds the
case it started before. Without one, the client makes a random key, so a repeated
call starts another case.

### Several Proposal author profiles

List the author profiles per register, with the default first. The following example assumes the facility register grants both profiles Proposal start.

```ts
import { createRegistryClient } from './service.ts'

const registry = createRegistryClient({ baseUrl: '/registry' })
const author = registry.facility.proposals
const counter = registry.facility.proposalsAs('facility-correction-applier')
```

With several profiles, `proposalsAs` accepts only the declared profile names.
Each client reuses one command object per profile, including the default, so
writes under the same profile share a queue.

### Proposal forms

Import the generated Proposal type for your register member, such as
`FacilityProposal` for `facility`. It covers Proposals returned by both `get()`
and `list()`. Start with the Action's input and attach files using its slot names.

```ts
const draft = await registry.facility.proposals.start('correct-address', { city: 'Springfield' })
const updated = await registry.facility.proposals.attach(draft, 'supporting-document', file)
```

When a slot's `accepts.documentTypes` lists the documents it takes, ask the
applicant which one the file is. Pass its `id` as `documentType` to `attach`, or
under the slot in `documentTypes` to `resubmit`.

Use `can.attach` and `can.resubmit` to decide which controls to offer.
When the register has one Proposal Action, Proposals from `get()` and
`list()` already carry that Action's type. If the register has several
Proposal Actions, check `actionId` before passing an Action-specific slot to
`attach` or `resubmit`.

```ts
import type { FacilityProposal } from './service.ts'

const proposal: FacilityProposal = await registry.facility.proposals.get(proposalId)
if (proposal.actionId === 'correct-address' && proposal.can.attach.available) {
  await registry.facility.proposals.attach(proposal, 'supporting-document', file)
}
if (proposal.actionId === 'correct-address' && proposal.can.resubmit.available) {
  await registry.facility.proposals.resubmit(proposal, { files: { 'supporting-document': file } })
}
```

Use `sentence('proposal.status.' + proposal.status)` from `@registrystack/client/core` for the default status text.

For one known Proposal use `registry.facility.proposals.get(id)`. For several,
`registry.facility.proposals.list({ id: ids })` returns `items`, `nextCursor` and
optional `notFound`. The last field covers only the IDs missing within this
page's cursor interval. Repeat the filters with each cursor until `nextCursor`
is null. A missing ID says nothing about whether another caller can see it.

### File types for attachments and uploads

Proposal `attach` and `resubmit` and Document Store `upload` normalise
`image/jpg` and `image/pjpeg` to `image/jpeg`, and `application/x-pdf` to
`application/pdf`. If the reported type is missing or unaccepted, they try the
file name extension, such as `.pdf`, `.jpg` or `.csv`, and use it only if the
slot or policy accepts the resolved type. If resolution fails, the error names
the accepted types. The server still verifies the uploaded bytes.

### Access profiles and refusal reasons

Each generated register module exports `profiles`, the profile IDs from the
register's OpenAPI operations, and `reasons`, the published Action availability
reason codes with their default sentences. Select a profile your session can use.
The facility register has separate profiles for reading, editing, and reviewing.
The minimal register uses one profile for directory editing and Proposal authoring.

Supply project guard labels with `guardLabels` in `available` or
`describeError`. Supply replacement sentences under `availability.<reason>`
in `clientSentences`.

## Create a credential offer

Install `evidence-oid4vci` in your service description to get `registry.oid4vci`
in the server entry. The example with every product includes it.
Configure the server token function with a bearer credential authorized to
create offers.

```ts
import { createRegistryServerClient } from './generated/services/breg-facility-all-products.ts'

const registry = createRegistryServerClient({
  baseUrl: 'https://registry.example.org',
  token: () => offerBearer(),
})
const { data } = await registry.oid4vci.call('createCredentialOffer', {
  body: { credentialConfigurationId: 'licence', subjects: [{ role: 'holder' }] },
})
const offerUri = data.credentialOfferUri
```

The module also types `createDraft13CredentialOffer`. It has no `health` or `readiness`:
every module of a service shares one base URL, so those calls would reach whichever
module the gateway maps `/health` to.
Wallet exchanges and discovery metadata use the OID4VCI protocol directly.

## Call the Adapter

Each Adapter project compiles its own `generated/openapi.json` facade contract.
The package includes a generated client for the default `dhis2-tracker` example
under `@registrystack/client/products/adapter-dhis2-tracker`, and
`registry-generate` generates typed clients for any Adapter project.

Build the client from a `Transport` with a bearer token function that returns a
trusted-machine token for each call:

```ts
import { Transport, allPages } from '@registrystack/client/core'
import { Client } from '@registrystack/client/products/adapter-dhis2-tracker'

const adapter = new Client(new Transport({
  baseUrl: 'https://adapter.example.org',
  token: () => service.currentAccessToken(),
}))

const { data: contract } = await adapter.call('adapter-effective-contract')
const { data: person } = await adapter.call('records-get.person', {
  path: { recordId: 'person-1' },
  headers: { 'x-registry-adapter-contract': contract.digest },
})
const people = await allPages(cursor =>
  adapter.records_search_personPage({ query: { limit: 25 } }, cursor))
const created = await adapter.call('records-create.person', {
  body: {
    data: {
      recordId: 'person-2',
      domainData: { org_unit: 'OU-1', tracked_entity_type: 'person' },
    },
  },
  headers: { 'x-registry-adapter-contract': contract.digest },
})
```

Write operations send your `idempotencyKey` or a generated UUID in the
`Idempotency-Key` header (formatted as a quoted Structured Field String when the
contract declares the GovStack Write pattern). Pass the effective contract
digest in `headers['x-registry-adapter-contract']` to fail closed with HTTP 412
if the served contract has changed.

To generate a client for your own Adapter project, pass the project directory
through the same `--register <member>=<path>` option as a BReg project:

```sh
npx --no-install registry-generate \
  --register tracker=./projects/dhis2-tracker \
  --route-prefix tracker=/tracker \
  --output ./src/service.ts
```

Selection rule: `registry-generate` treats a project directory as an Adapter
project when it contains `project.yaml` declaring
`apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1` and
`kind: AdapterProject` (and no `registry.yaml`). If `generated/openapi.json` is
already present in that directory, the generator reads it directly. Otherwise,
if the directory contains `pack.yaml`, the generator compiles it with
`adapterctl compile` (`RSTACK_ADAPTERCTL_BIN` or `adapterctl` on `PATH`,
requiring a compatible minor version before 1.0). A directory that carries both
`registry.yaml` and `project.yaml`, an Adapter project with `--author-profile`,
or an uncompiled Adapter project without a local `pack.yaml` is refused.

Adapter members are exposed only on `createRegistryServerClient`, never on
`createRegistryClient`, because the Adapter serves trusted-machine bearer tokens
and does not support browser session delegation.

## Call Registry MCP

Use `@registrystack/client/mcp` from a backend or script. Give it the gateway
base URL and a token source for the gateway's protected resource. Each POST
goes to `/mcp` under that base and reads the current bearer token. If the token
source supplies no usable token, the call fails locally with reason `token`.

```ts
import { McpClient } from '@registrystack/client/mcp'

const mcp = new McpClient({
  baseUrl: 'https://gateway.example.org',
  token: () => session.currentAccessToken(),
})

const server = await mcp.initialize()
const { tools } = await mcp.listTools()
const tool = tools.find(tool => tool.name === 'list_my_review_tasks')
if (tool) {
  const result = await mcp.callTool(tool.name, {})
  console.log(result.structuredContent)
}
```

`initialize` requests MCP protocol version `2025-11-25`, checks that the
gateway negotiated that version, and acknowledges initialization before
returning the server information. The maintained gateway uses stateless JSON
replies. If an initialization response includes an MCP session ID, the client
sends it in the acknowledgement and subsequent requests to the same endpoint. The tool catalog and argument schemas depend on the gateway's
configured bindings and the caller's access. Each call accepts an optional
`AbortSignal`. The client uses the shared `transport`,
timeout and response limit options. Bearer calls require HTTPS or loopback HTTP.

HTTP failures, JSON-RPC errors and tool failures throw `RegistryError`.
A validated gateway problem preserves its code. JSON-RPC errors expose their
numeric code as `error.problem?.rpcCode`. Tool and catalog failures expose a
validated provider code as `error.code` and a safe trace ID as `error.traceId`
when supplied. A missing or invalid provider code falls back to
`mcp.tool-error` or `mcp.json-rpc-error`. If `outcomeUnknown` is true, check the operation's outcome
with the service before trying it again. The client provides explicit JSON
calls for initialization, listing and invocation. Streaming, server-initiated
requests, automatic retries and running tool sequences are outside this API.

## Invoke a holder-authorized Action from a trusted host

Use `@registrystack/client/holder-function` on a trusted host that receives a
signed-in person's bearer on one private, gateway-only route. This entry point
is pre-1.0 and may change.

`createHolderActionHandler(binding, prepare)` returns a Fetch handler for one
declared function path. The host owns the binding: its `kind`, the exact path,
a preparation deadline, the submission and preparation parsers, and `invoke`,
which calls one generated BReg Action with one fixed access profile and the
caller's bearer. A `target` binding acts on one existing Record and needs its
reviewed condition. A `create` binding makes one new Record and takes no
target. `prepare` is the declared function. It receives only the projected
value the submission parser returns and a signal, never the Request, a
header, the bearer or a product client. Its result passes the preparation
parser, so it cannot select another product, Action, access profile, target,
owner or attempt key.

The binding minimises arguments. It does not isolate the function: `prepare`
runs in the host's process and can reach whatever that process can, including
the next caller's request. Use it only for trusted, reviewed function code,
and run unreviewed functions outside the host's process. Who owns a created
Record comes from the host's preparation parser, which admits only the
Action's inputs, and the BReg Action's own plan and row boundaries, not from
this handler. BReg scopes attempt keys per issuer, subject and key. Bind
`create` only to an Action that inserts a Record. Bound to one that patches,
BReg refuses the unconditioned patch under the default `condition-required`
concurrency, and the handler relays that refusal. Under `current-revision` the
patch commits with no condition and every answer is unresolved.

The handler checks only the bearer's shape. BReg verifies the bearer when the
Action is called, after `prepare` has run, so serve the handler only behind the
Session gateway, on a listener nothing else can reach. The binding's path is
the browser-facing `/api/functions/<name>`. If your gateway relays to
`/functions/<name>`, hand the handler a request with the browser-facing path.

Pass `{ onOutcome }` as the third argument to hear one outcome per answer:
its class (`succeeded`, `unauthenticated`, `request-refused`,
`preparation-failed`, `preparation-refused`, `preparation-deadline`,
`cancelled`, `product-refused` or `unresolved`), the attempt key once the
handler has checked it, and the HTTP status. An outcome carries no submitted
or prepared value and no credential, so a host can log it whole. The hook may
be async. A hook that throws or rejects is logged as `The holder outcome hook
failed.` and leaves the answer unchanged.

An answer with code `holder-action.outcome-unresolved` means BReg may have
acted. Keep the original attempt key and body until a matching receipt
arrives, including through an ordinary refusal of a retry such as an expired
sign-in. A new key can create a second Record.

## Generate a service

Install the package in your application with Node 24.

```sh
npm install @registrystack/client
```

If you use `rstack`, run `rstack client generate` with the same options shown below.
It uses the package installed in your application and the BReg CLI resolved by `rstack`.

Run the generator from your application directory with `bregctl` on `PATH`.
You can also set `RSTACK_BREGCTL_BIN` to the executable path.
Install `bregctl` from the same Registry Stack release as your client package.
Before 1.0, the generator refuses a compiler from another minor release.
For example, client 0.49.0 with `bregctl` 0.47.0 prints:

```text
bregctl version 0.47.0 is incompatible with client version 0.49.0. Use bregctl from a compatible Registry Stack release.
```

```sh
npx --no-install registry-generate \
  --register facility=./projects/facility \
  --author-profile facility=facility-correction-author \
  --route-prefix facility=/facilities \
  --register directory=./projects/directory \
  --author-profile directory=directory-editor \
  --route-prefix directory=/directory \
  --products documents,casework,evidence \
  --output ./src/service.ts
```

The command runs `bregctl generate openapi` for each project and writes
`service.ts`, `service.facility.ts` and `service.directory.ts` in your application.
The generated files import the installed web client package.
Import the factories from `./service.ts`. Repeat `--author-profile member=profile`
for additional author profiles. The first profile for a member is the default
for its Proposal commands. The optional `--route-prefix` sets the member's path
under the service's gateway base. Supply a path such as `/facilities`. Products
share the gateway base directly.

Use `--products documents,document-generation,booking,notifications` to give a
server separate `registry.documents` (Document Store) and
`registry.documentGeneration` (Document Generation) clients alongside
`registry.booking` and `registry.notifications`. Use the product ID
`document-generation` in the import path. All four modules export `Client`.

If the service has several Casework projects, pass `--casework-project <member>`
once for each and leave `casework` out of `--products`. Each member has its own
Casework client, for example `registry.northOffice`. Set
`caseworkProjects.<member>.routePrefix` when you create the server or page
client. Every project needs its own path, so a call for one office cannot reach
another.

Register members cannot use a product ID or the corresponding JavaScript field.
If a register uses `booking`, `notifications`, `flow`, `document-generation` or
`documentGeneration`, the generator stops before writing any files. Give the
register a different member name, for example `--register appointments=./projects/booking`,
and use the same member for its route and profiles. The project path can stay unchanged.

The command reports a missing compiler, a project that fails to compile, and an
output inside the installed package. You can generate a single register with one
`--register` flag and still use `registry.facility` in your application.

Every generated register and service records the Stack and web client versions.
The web client follows the Stack release version.
Before 1.0, the client versions must share a minor version, so `0.48.1` works with `0.48.4`.
From 1.0, they must share a major version.
Patch differences are always accepted.

The generator must resolve `@registrystack/client` from the output directory before it writes files.
If resolution fails, install the package in your application.
The runtime checks the recorded client version when you construct a client.
If either check fails, regenerate with the command from your installed package.
You can also install the matching package version named in the error.

### Inspect a Function without running it

For a trusted local authoring host, `@registrystack/client/generate-function-declarations`
exports `generateFunctionDeclarations` and `functionLibraries`. Build the package first.
On an explicit load or check, use the selected preview's own bindings and the matching
BReg OpenAPI generated by the owner. Supply relative paths and lowercase SHA-256
digests of the exact admitted bytes. Include every input of the binding in the
dependency set. A host that lacks those inputs should omit the declarations.

```ts
const declarations = generateFunctionDeclarations({
  basis: { service: "service.yaml", serviceDigest, dependencies, generatorVersion },
  registers: { licences: { project: "project/registry.yaml", member: "licences", openapi } },
  functions: { renew: { page: true, products: { licences: "breg" } } },
})
```

The result holds virtual `.d.ts` files, the exact import names and a map from
generated declarations to native registers and Action arguments. It contains no
handler or server implementation. Keep it in memory. Its digest detects changed
content. Only accept it from the trusted generator. It conveys no permission to
invoke an Action.

In a worker, use the matching TypeScript version and the library files returned by
`functionLibraries()`. Pass only authorized `.ts` and `.js` text in `files`, keyed
by path relative to the chosen root. Compute `expected` independently from the
current service, generator and dependencies, including unsaved changes.

```ts
import { createFunctionLanguageService } from "@registrystack/client/function-authoring"

const view = await createFunctionLanguageService({ files, libraries, declarations, expected })
try {
  const method = view.service.getDefinitionAtPosition(path, methodOffset)
  const action = view.resolve(path, argumentOffset)
} finally {
  view.service.dispose()
}
```

Offsets and spans count UTF-16 code units. Ordinary TypeScript features remain on
`view.service`. Use `view.update(path, text)` for edits to an admitted script.
Dispose the view on a selection, access, binding or dependency change. Discard
answers for earlier buffer versions. Validate native targets through the matching
native definition query before navigating. Dynamic names, missing types and
outdated declarations cannot establish a native link. A JavaScript helper does
not replace the checked `functions/<id>/index.ts` entry.

For an empty literal argument such as `register.invoke("", input)`, call
`view.actionsAt(path, offset)` between the quotes for the bound Action targets.
Confirm the target and source revision before proposing an insertion.

For isolated generation, run `node dist/function-declarations-cli.js` with
the same input as `generateFunctionDeclarations` plus `version: 1` on standard
input. Use a trusted host to enforce time and memory limits. The command reads
up to 16 MiB and writes up to 8 MiB of declaration JSON. It exits nonzero on
failure and leaves out project text and error details.

The optional local Node provider reads one trusted host request on stdin at
`node dist/function-provider.js`. The host builds the request from its authorized
saved capture and the selected cursor. An agent may choose an admitted cursor.
Keep the executable, root, script bytes, declarations and basis under host control.
Bound process time and memory.

```ts
const request = {
  version: 1, files, declarations, expected,
  position: { file: "functions/renew/index.ts", version: 0, line: 10, character: 44 },
}
```

The saved cursor uses zero-based UTF-16 columns, counting the BOM and treating
CRLF as one line break. A host with an absolute UTF-16 offset may replace
`position` with `path` and `offset`. The result has the same coverage, target
and range as `view.resolve`.

For a complete result with a target, recheck authorization and the exact
saved inputs, including helpers outside the native inventory. From the same
authorized root, pass this JSON request to
`registry-language-server --authoring-query service.yaml`. Use the revision
from the earlier saved service query.

```ts
const definition = {
  protocol: "registry-authoring/v1", scope: "local", operation: "definition",
  expectedRevision: savedRevision, target: result.target,
}
```

Follow a single confirmed destination only on the matching revision. For a
register the target key is the bound instance and its definition can have a
different registry ID. Mark script coverage incomplete when the provider is
absent, unresolved or stale. A confirmed definition conveys no caller access.

### Inspect a register from a server

A generated server register has `registryMetadata()`. For example, a function
with the `facility` register declared under `asCaller` can read its active package
as the person who called.

```ts
const { data } = await ctx.asCaller.facility.registryMetadata()
const { id, version, revision, recordTypes, actions } = data
```

This calls `GET /v1/registry` on that register with its configured profile, if any.
BReg decides what the caller can see. The `RegistryMetadata` type from
`@registrystack/client/tasks` describes the returned summary. Each Record type
has an ID and route. Each Action has an ID, display text and execution mode,
with review and application settings for a Proposal. BReg can omit `actions`.
Absence says nothing about other callers or the authority to perform an Action.

The method accepts `signal` and `maxResponseBytes`. A refusal throws a
`RegistryError` with the HTTP status. Invalid v2 summary fields fail with
reason `schema`. Page clients omit the method. Return only the fields the
page needs from a function.

### Serve a page without a bundler

Compile the generated TypeScript once with the TypeScript compiler installed
in your application. This emits `public/service.js` and its sibling register
modules.

```sh
npx --no-install tsc --strict --target ES2023 --module ESNext \
  --moduleResolution Bundler --outDir public src/service.ts
```

Copy the installed package's `dist/` contents into
`public/vendor/registry-client/`, keeping the directory structure. If your
server serves `public/` at the site root, put this import map before the page's
first module script. The entries cover a service generated above with
Proposals, Documents, Casework and Evidence. For other generated services,
map each imported `@registrystack/client/products/<name>` to
`/vendor/registry-client/generated/<name>.js`.

```html
<script type="importmap">
{
  "imports": {
    "@registrystack/client/core": "/vendor/registry-client/core.js",
    "@registrystack/client/schema": "/vendor/registry-client/schema.js",
    "@registrystack/client/tasks": "/vendor/registry-client/tasks/index.js",
    "@registrystack/client/products/documents": "/vendor/registry-client/generated/documents.js",
    "@registrystack/client/products/casework": "/vendor/registry-client/generated/casework.js",
    "@registrystack/client/products/evidence": "/vendor/registry-client/generated/evidence.js"
  }
}
</script>
<script type="module">
  import { createRegistryClient } from '/service.js'
  const registry = createRegistryClient({ baseUrl: '/registry' })
</script>
```

Successful calls return an object
with `data`, HTTP `status` and `headers`, and the request's `idempotencyKey`
when applicable. Supported representations are typed through `accept` where
the operation declares a response media type. Empty success has
`data: undefined`. Declared binary responses have `data.bytes` and
`data.mediaType`. A declared 304 has `status: 304` and `data: undefined`. JSON responses
tolerate fields added by newer servers while checking the declared members.
The TypeScript types expose the declared fields. JSON integers outside
−9,007,199,254,740,991 to 9,007,199,254,740,991 are rejected on decode.
Compact Evidence credentials have `data.text` and
`data.mediaType`. Verify signed Evidence against your relying-party trust
policy before using its assertion.

Use HTTPS for a remote registry. The client infers `verified-tls` from an HTTPS
base and accepts that value explicitly in `transport`. For local development,
HTTP accepts `localhost`, `127.0.0.0/8` and `::1`, with or without a `token`.
It infers `loopback-plaintext` for those HTTP bases and accepts that value
explicitly. `localhost` resolves through the operating system. An IPv4-mapped
loopback literal requires HTTPS. A base that names a blocked cloud metadata,
unspecified or multicast literal is refused under either scheme, including
its IPv4-mapped, NAT64 and IPv4-compatible IPv6 spellings.

Remove `allowInsecureHttp`, `allowedPrivateCidrs` and
`transport: 'private-network-plaintext'` from existing client options. The
client refuses the last two during construction. For a private service,
use a TLS listener that the client runtime trusts.

On a container network (Compose), put a TLS hop in front of the module and
give the runtime its CA, or call through a gateway's HTTPS listener. In
Supabase's edge runtime, set
`DENO_TLS_CA_STORE=mozilla,system` and `SSL_CERT_FILE=/ca/ca.crt` on the functions
service, with the deployment's CA mounted read-only at `/ca/ca.crt`. No function
code changes. `DENO_CERT` does not work, and `SSL_CERT_FILE` alone does not work
without the store setting. As a code fallback, use
`Deno.createHttpClient({ caCerts: [pem] })` with the PEM taken from an
environment variable, because a user worker cannot read a mounted file.
Supply a base without credentials, query, fragment, or `.` and `..` segments
(plain or percent-encoded). A path prefix is preserved. In a browser the base
can be a path such as `/registry`. It resolves against
`globalThis.location.origin` and then follows the same rule. Where there is no
page origin, a path is refused. A refused base throws
`TypeError('Invalid registry base URL')`. The server entry's token function runs on each call. It may return a
string or a promise of one. Fetch omits ambient credentials. Every call handles redirects manually. Every
call, including page methods, Actions and byte transfers, accepts an
`AbortSignal` in `signal`. For a JSON or text call, the 10-second default
deadline covers the exchange including token acquisition and reading the
response. The default response cap is 8 MiB and can be set with
`maxResponseBytes` on the client or on one call.

## Byte transfers

A byte transfer is an operation whose request body is not JSON or form fields,
such as a document upload. An operation whose success answer is read as bytes,
such as a download, is one too.
When Document Generation offers both PDF and JSON, the response media type selects the
transfer rules. A JSON response uses the whole-call deadline and JSON cap.

- An upload body is a `Uint8Array`, a string, or a `Blob` such as a `File` from
  a file input. A `Blob` is sent as given.
- `timeoutMs` is an idle deadline. It restarts when the answer's headers arrive
  and each time a chunk of the body arrives. A slow download that keeps moving
  finishes, and one that stops fails with reason `timeout`.
- While an upload is sent, the deadline is `timeoutMs` plus one second for
  each 16 KiB of body. That allows an upload rate as low as 128 kbit/s.
- Pass `onProgress(loaded, total)` to track bytes. In page mode, an upload
  with this callback uses `XMLHttpRequest` when available. It reports upload
  events and uses `timeoutMs` again once the upload finishes. This path uses
  `XMLHttpRequest`, not a `fetch` you supply in the client's options. Fetch
  uploads report the full size once response headers arrive.
- Fetch uses manual redirects. `XMLHttpRequest` can follow redirects, so the
  client refuses an answer whose final URL differs from the request URL. A
  redirected write has an unknown outcome. On a 307 or 308 from the page's own
  origin, the body, `Registry-Client` and `Idempotency-Key` may already have
  reached the redirect target before the client can refuse. Cookies do not. Keep
  the page's own origin from redirecting a registry route.
- Downloads report bytes as they arrive. The total comes from a plausible
  `Content-Length` when available and is otherwise `undefined`.
- Progress callbacks must not throw. The client logs a fixed message once
  per call if a callback throws, and the transfer continues.
- Set a per-call `maxResponseBytes` to bound a transfer answer, for example
  `{ maxResponseBytes: 50 * 1024 * 1024 }`. Larger answers fail with
  `too-large`. Page-mode 401, 408, 502, 503 and 504 answers are read up to the
  client's cap, or the call's cap if that is larger.

See [the transfer tests](tests/transfer.test.ts) for the transport behaviour.

## Page mode

A page whose session part signs its calls uses `createRegistryClient`, which takes no token:

```ts
const registry = createRegistryClient({ baseUrl: '/registry' })
```

A base path such as `/registry` resolves on the same origin as the page.
You can also use an absolute URL on that origin. Use an absolute URL in a
runtime without a page origin. The page calls its own origin's
session part, which forwards the call to the registry with the bearer token. No
registry answers a cross-origin page call, and the browser refuses one. A page
client whose base is an absolute URL on another origin refuses the call with a
`TypeError` before anything is sent. The page's own origin must not redirect a
registry route to another place. A redirect would carry the request, its body and
its `Idempotency-Key` along with it. The client refuses a redirected answer. For a
keyed operation, the idempotency key makes a 307 or 308 replay to the same URL
harmless. A 303 replays as a GET with no body.

- The client sends no `Authorization` header.
- A call that sets `Registry-Source-Authorization` or `Registry-Source-Profile`, in any
  case, throws a `TypeError` before anything is sent. A direct server client may supply those
  headers for a pair-mode provider.
- Fetch sends cookies with `credentials: 'same-origin'`, so they go to the
  page's own origin only. The server entry sends `'omit'`.
- The page client sends `Registry-Client: page` on every call. The session part
  requires it on every route. The exported `registryClientHeader` constant holds
  the name and value, and a header of that name in a call's options is
  replaced. The server entry does not send it.
- A 401 is the session service's own answer when it carries all three of the
  header `Registry-Session-Answer: 1`, an `application/problem+json` body with
  `code: 'session.expired'` and `status: 401`, and the body's `type`
  `https://id.registrystack.org/problems/registry-platform/session/expired`.
  It reports `sign-in-expired`. Keep the person's unsent values and offer to
  sign in again. The gateway removes the header from every product answer, so a
  product answer that carries the code alone is a product answer.
- Other 401 answers report `configuration` or a body size error. Keep the
  person's unsent values and route a configuration refusal to the service
  operator using the module named in `error.message` and `error.product`. The
  sentence a person reads names no module.
- A 503 is the session service's own answer when it carries the same header, an
  `application/problem+json` body with `code: 'session.unavailable'` and
  `status: 503`, and the `type`
  `https://id.registrystack.org/problems/registry-platform/session/unavailable`.
  It reports `unreachable`. The session part forwarded nothing, so you can offer
  a retry. Any other 503 is a product failure, and a write it answers has an
  unknown outcome.
- A page 401 or 503 is read up to the client's `maxResponseBytes` even when a
  call sets a smaller cap, so a small cap does not hide an expiry.
- These session and configuration failures have `outcomeUnknown: false`.
  A bare 403 still means the person is not allowed.
- A marked 503 `session.busy` means Session refused a function admission for
  capacity. The client reports `reason: 'busy'` and `outcomeUnknown: false`.
  A busy read can retry once after `Retry-After` within the call's timeout
  and at most 2 seconds later.

- In a page and on a server a 412 has `reason: 'stale'`. Reload and try again. The Base
  Registry Engine (BReg) also answers a refused guard with 412, so it is
  `stale` too, and `describeError` still shows that guard's label.

Operations authenticated by a signature never send cookies. See
[the page-mode tests](tests/page.test.ts) for these answers.

## Errors and writes

`describeError(error)` always shows a fixed sentence and never repeats the
response detail. An error the client raised itself with a `client.` code shows
that code's sentence from `clientSentences`, the one table a programme replaces
through `describeError(error, { clientSentences })`, or a generic sentence for
a code the table lacks. Its `detail` stays on the error for developers. A
`client.` code that arrived in an answer is a product failure and gets the
usual sentence. When `outcomeUnknown` is true, the sentence asks you to check whether
the change was made before trying again. For a refused BReg guard, pass the labels your project declares
for its guards, keyed by `guardReason`, as
`describeError(error, { guardLabels })`. The sentence is then that label, and
otherwise a fixed sentence. The OpenAPI document does not carry guard labels.
A direct change that BReg accepts only through a Proposal (409
`mutation.proposal-required`) gets its own sentence. Read the Actions the caller
may start from `error.problem.actions`.
Read `traceId` from the error.

`RegistryError.kind` distinguishes a validated product refusal, an unreachable
exchange, and an unexpected response. `reason` adds a value-free classification
such as `token`, `timeout`, `media`, `schema`, or `unsafe-integer`. Inspect the
HTTP status and the validated, correlated `problem`, `code`, `detail`, or
`traceId` when available. The explicit, non-enumerable `raw` accessor returns
a copy of a complete response body within the cap. It can contain reflected
request data. Notifications exposes `retryAfterSeconds` only for a validated 429
with a single delta-seconds value from 1 through 86,400. Calls make one
exchange. Declared empty Casework 404 and 410 refusals throw a
`RegistryError` with `kind: 'refused'` and the HTTP `status`.
These replies carry a valid `traceparent` and omit both the body and
`Content-Type`. Inspect the status when `problem` is absent.

Writes declaring `Idempotency-Key` use your `idempotencyKey` or a generated
UUID by default. Operations without that header send no key. The answer
and error include the key the call used or would have sent. `outcomeUnknown`
marks a dispatched mutation whose outcome could not be established, including
a transport failure, 5xx, or unreadable success. Failures before dispatch and
4xx responses leave it false.

For receipt reads, always pass the original `idempotencyKey` to `client.call`.
The client never generates a replacement key for a read.
The generator lists dedicated receipt reads by contract and route and
stops if it finds an unlisted keyed read.

| Product | Operation | What to send with the key |
| --- | --- | --- |
| Casework | `lookupReviewAcceptance` | The original submission digest in `headers['Registry-Review-Submission-Digest']` |
| Document Store | `readDocumentReservationReceipt` | The original reservation body |
| Document Store | `readDocumentGrantReceipt` | The original `path.documentId` and grant body |
| Notifications | `readMessageReceipt` | The original message submission body |
| Booking | `readAppointmentReceipt` | The original appointment creation body |

To give up a Document Store request whose answer was lost, call
`settleDocumentReservation` or `settleDocumentGrant` with the original
`idempotencyKey` and body. The client refuses the call without the key. The
answer `closed` is final. `found` returns what the key already created.

To give up a message whose answer was lost, call the Notifications operation
`settleMessage` with the original `idempotencyKey` and body. The client refuses
the call without the key. The answer `prevented` is final. `accepted` returns
the receipt of the message that was already accepted.

For a BReg immediate Action, keep the original target, access profile,
command (including preconditions) and key. Use `client.call` on the same
Action operation with `body: { lookupReceipt: command }` or, where supported,
`body: { observeReceipt: command }`. Both read without invoking the Action.
An observation can return 409 `action.receipt-absent` while the original
write is still in flight. A read's `outcomeUnknown: false` describes the read
alone. The write may still commit.

The static minimal and facility clients support lookup and observation.
For settlement, check that the Action advertises `settleReceipt` in the
selected profile's live `GET /openapi.json`. Generate the register module
from that document with [`generate.ts --breg`](#generate-build-and-test).

Use `body: { settleReceipt: command }` only when authorized to prevent a first
write. Settlement spends the original key and returns the committed receipt
or `{ settlement: 'prevented' }`. If its outcome is unknown, repeat that
exact settlement with the same key.

An exact replay of a BReg write returns its retained receipt. A changed
request under the same key receives 409 `idempotency.key-reused`. Use a new
key if you recompute the input and start a new write.

A call that cannot be built throws `TypeError` before anything is sent. Examples
are a missing path value, an undeclared media type, or a receipt lookup or settlement
without its key. Every other failure is a `RegistryError`.

Operations that a Standard Webhooks signature authenticates, such as
BReg `receiveReviewCompletion`, take the
exact signed body as a `Uint8Array` and send those bytes unchanged. The client
asks for no token and sends no bearer credential on them.

For unkeyed operations, use the route's recovery behavior.

- Document Store erasure is repeat-safe and retains the original due time.
- Booking source-busy reconciliation can repeat the original body and
  expected revision. A later conflict leaves the earlier outcome unresolved.
  Hold release uses the hold ID as its server-side replay key.

## Pagination and BReg Actions

```ts
import { allPages } from './core.ts'

const contacts = await allPages(cursor => client.records_contact_listPage({
  query: { accessProfile: 'directory-editor', limit: 25 },
}, cursor))
```

Page methods are generated only for read operations. They normalise product
responses to `Page<T> { items, nextCursor }`. Use `pages(load, cap)` to iterate or
`allPages(load, cap)` to collect the items. Both default to 100 pages
and throw `RangeError` if a cursor repeats or a continuation remains at the
cap. A null or empty cursor ends iteration. Cursor values are opaque. BReg Record list follow-up requests carry only the
selected access profile and `cursor` on the same route. The first
request carries filters and page size. Other cursor routes retain their
query options.

`pages` returns an iterator you can step with `next()`. A page that fails to
load rejects that call and leaves the walk where it was, so the next call loads
the same cursor again. A failed load does not count toward the cap. A "Next"
control can keep one walk and retry after a failure. `pages` never retries by
itself, so each attempt is one the caller asked for. The `load` function you
pass must only read a page, because a retry runs it again.

```ts
const walk = pages(cursor => client.records_contact_listPage({}, cursor))
const { value } = await walk.next()
if (value) console.log(value.items)
```

Use `list(recordType, options)` for the register's top-level list of a record
type. The query profiles published for the route determine the options.

```ts
const page = await client.list('licence', {
  accessProfile: 'licence-officer',
  where: { status: ['active', 'suspended'], holderName: { startsWith: 'Dep' } },
  orderBy: 'expiresOn',
  limit: 20,
  count: true,
})
if (page.nextCursor !== null) {
  const next = await client.list('licence', { accessProfile: 'licence-officer', cursor: page.nextCursor })
}
```

- `where` keys are the profile's filterable properties. A value is an
  equality (`'active'`), a list for `in`, `{ startsWith }`, `{ contains }`,
  `{ isNull }`, or a range with `gt`, `ge`, `lt` and `le`. Each form needs the
  matching operator in the profile. All filters hold together.
- `orderBy` is one sortable property, or `'property desc'` where allowed.
  `select` lists selectable properties. `count` is allowed only with
  `allowCount`. `limit` runs from 1 to the profile's `maximumPageSize`.
- A list with several query profiles or a route that requires a profile needs
  either the service default or an explicit `accessProfile`. The explicit
  profile takes precedence. The client checks filters against the resolved profile.
- A profile with `requiredFilters` lists only when `where` holds an equality
  filter on every property of one alternative (`{ fields, minimumLength? }`).
  An empty or absent `requiredFilters` list requires no filter, and an `in`
  list does not count. When an alternative sets `minimumLength` (1 to 1024),
  each equality value in `fields` must hold at least that many Unicode scalar
  characters before quoting or escaping. From 0.60, the generator accepts only
  `{ fields, minimumLength? }` alternatives and refuses the pre-0.60
  array-of-arrays shape. When upgrading an application with `requiredFilters`
  to 0.60, regenerate its client from the 0.60 BReg project using
  [Generate a service](#generate-a-service), then run your application's
  type-check and tests. For repository maintenance of committed examples, see
  [Generate, build, and test](#generate-build-and-test).
- When the call names its profile, TypeScript enforces the profile's allowed
  options and required filter field presence, not `minimumLength`. The client
  checks the resolved profile's rules, including `minimumLength`, at run time
  before sending anything. A refusal is a `TypeError` naming the property and
  profile, never a filter value.
- The answer is `{ items, nextCursor }`, plus `count` when the answer carries
  it. A null cursor ends the list. With `cursor`, keep the same access profile.
  If the first page used the default, omit `accessProfile` again. If it named
  a profile, repeat that profile.
  The client refuses `where`, `orderBy`, `select`, `count` and `limit` alongside `cursor`,
  because the cursor carries them.
  The continuation sends only the access profile and the cursor.
- Sub-collection lists use `call` by operation ID or their generated page method.

Each item is `{ id, revision, data }`. The fields come from the record's
`recordId`, `revisionId` and `domainData`. Pass the row ID to
`read` to load the detail page in the same shape.

```ts
const row = await registry.facility.read('facility', id, { accessProfile: 'facility-reader' })
console.log(row.data.name)
```

The type of `data` describes the record's declared fields. A profile or
selection can return only a subset. A read that takes a profile uses the
service default unless the call names its own. If the route requires a profile
and neither is set, the client refuses before sending. A valid 404 problem
remains a refusal.

`invoke` takes Actions that apply at once. Use `proposals.start` to start a
Proposal Action. If an untyped caller passes a reviewed Action
to `invoke`, it gets a fixed message pointing to proposals before dispatch.

```ts
const input = { contactId, email: 'alice@example.org' }
// When the form opens, retain the conditions for the version the person sees.
const preconditions = await client.conditions('update-contact-email', { contactId })

// When the form has its inputs, check whether to offer the action.
const { available, reason } = await client.available('update-contact-email', input)
showReason(reason)

// On confirmation, use the conditions from when the form opened.
if (available === true) {
  await client.invoke('update-contact-email', input, { preconditions })
}
```

Action IDs, input members, access profiles, and Record fields come from the
project contract. Use target condition inputs for the named Action and the same
target in the invocation. Each returned condition carries that target's
`ifMatch`. The `invoke` signature requires conditions for Actions that declare
them and disallows them for Actions with no required conditions. `invoke` never
reads target conditions by itself. The `ifMatch` it sends is the one the person
saw, so a change made since then is refused rather than overwritten.

Pass the target input and any answers you already have to `available`. Offer
the Action when `available` is `true`. A `null` means availability is unknown.
Show `reason` and use `missingInputs` to mark fields the person needs to fill in.
If the Action has multiple reference inputs, select one with `targetInput` in the
options and supply its value. The helper accepts Actions with an availability route.

```ts
const check = await registry.facility.available('register-facility', { operatorId })
if (check.missingInputs) highlight(check.missingInputs)
```

When the register names a refused guard in the answer's `code`, the helper
returns it as `guardReason` and uses the matching label from your `guardLabels`
before falling back to the words table.

For `list` and `read`, generated types follow the response schema's required
fields. A `domainData` field can be absent when the access profile does not
disclose it or your `select` option leaves it out.

```ts
showText(row.data.name ?? 'Not shared')
```

Each BReg module exports `actionInputs`, keyed by Action ID. It is empty for a
project without Actions that declare inputs. An entry holds the
Action's `display`, `inputMode`, and `inputs` exactly as the OpenAPI document's
`x-registry-action` declares them, so a form can be built from it.

## Verify a delivery

```ts
import { verifyDelivery } from './webhook.ts'

const event = await verifyDelivery(rawHeaderPairs, rawBodyBytes, {
  currentKey,
  previousKey,
  eventIdMember: 'id',
})
```

Pass the original bytes and the original header pairs, preserving duplicate
header instances. Capture the pairs before an HTTP framework combines repeated
fields. The pairs must hold exactly one each of `webhook-id`,
`webhook-timestamp`, `webhook-signature`, and `content-type`, and the content
type must be exactly `application/json`. A body over 1 MiB (1,048,576 bytes,
the bound every Registry Stack verifier shares) is refused with
`body-too-large`. Keys are 32 to 64 exact bytes and may not start with `whsec_`.
The signature header accepts up to four entries. The verifier checks the
Standard Webhooks `v1` HMAC through WebCrypto and a five-minute timestamp
window. Rotation accepts a signature under either key.

Registry Stack additionally restricts `webhook-id` to 1–256 visible ASCII
characters without a period and binds it to the signed JSON member. The
default member is `id`. Use `eventIdMember: 'eventId'` for review completions
or `eventIdMember: null` when only the signature, timestamp, and JSON object
are required. Use `DeliveryError.code` to distinguish failures. Keep keys in
trusted execution environments. Replay tracking belongs to the receiving
application.

## Receive a delivery in a function

The Registry delivery helpers refuse a signed envelope with a top-level
`posture` member. For generic Standard Webhooks payloads, use
`verifyStandardDelivery` or `verifyStandardRequest` with the same options.

`verifyRequest` takes the incoming `Request` and the key. It checks the headers
and the content type first, so a refused delivery is never read. It then reads
the body stream once, up to 1 MiB, so the function does not clone the request.
A body that cannot be read is refused with `invalid-body` and nothing from the
read error. This Deno function runs the same way on Supabase Edge Functions.

```ts
import { DeliveryError, verifyRequest } from './webhook.ts'

const keyText = Deno.env.get('REGISTRY_WEBHOOK_KEY')
const currentKey = new TextEncoder().encode(keyText ?? '')
if (currentKey.length < 32 || currentKey.length > 64) {
  throw new Error('Set REGISTRY_WEBHOOK_KEY to the 32 to 64 byte delivery key.')
}

Deno.serve(async request => {
  let event: Record<string, unknown>
  try {
    event = await verifyRequest(request, { currentKey })
  } catch (error) {
    if (error instanceof DeliveryError) return new Response(null, { status: 400 })
    throw error
  }
  // Do the work only here, after verification. Log the delivery ID and event type, nothing else.
  console.log('verified delivery', request.headers.get('webhook-id'), event.type)
  return new Response(null, { status: 204 })
})
```

How it behaves:

- The key is the secret's bytes exactly as the sending product reads them from
  its file. A key written as 43 base64url characters is used as those 43
  characters' bytes. It is not decoded.
- The function stops at startup when the key is unset or outside 32 to 64
  bytes. A 64-character key with a trailing newline is 65 bytes, so it stops
  there too. The sending product refuses that key file at startup as well.
- The signature covers the webhook ID, the timestamp and the body. It does not
  cover the URL.
- A delivery more than 300 seconds from the function's clock is refused.
- A `webhook-signature` header sent twice is refused.
- Deliveries can repeat. Store `webhook-id` with a digest of the body before
  acting, and refuse a different body under a stored ID. See the Duplicates
  section of the delivery signing reference.
- The default `eventIdMember` is `id`. Pass `eventIdMember: null` or
  `'eventId'` as described above.

## Generate, build, and test

From the repository root:

```sh
npm --prefix clients/typescript ci
npm --prefix clients/typescript run generate
npm --prefix clients/typescript run check:generated
npm --prefix clients/typescript run check:types
npm --prefix clients/typescript run build
npm --prefix clients/typescript test
npm --prefix clients/typescript run test:deno
```

With a matching `bregctl` on PATH or in `RSTACK_BREGCTL_BIN`, compare the
declaration export against the compiled Medical renewal preview offline.

```sh
node --test clients/typescript/tests/function-authoring-medical.ts
```

`test` runs the Node tests. `test:deno` runs the transport and delivery tests
under Deno and needs Deno installed.

To run the live tests, build the product and operator binaries from the same
checkout and build the client as above. You also need Docker, Python 3,
Node.js 24, Deno and Playwright's Chromium.
Set `SESSION_TEST_DATABASE_URL` to a disposable PostgreSQL database on
loopback without TLS. Registry Session uses one role for both migrations
and runtime access. From the repository root, run
`npm --prefix clients/typescript run test:live -- --require-deno`.

For repository maintenance, use `npm run generate` to refresh committed examples
and `npm run check:generated` to verify them. The `--local-imports` flag is for
maintaining individual examples in this repository. In your application, use
[Generate a service](#generate-a-service) to generate imports from the installed
`@registrystack/client` package.

```sh
node clients/typescript/generate.ts --breg --local-imports \
  /path/to/project/generated/openapi.json clients/typescript/generated/my-registry.ts
```

Pass `--check` to verify a single output without writing it. Unsupported schema
constructs report a JSON pointer. For a deliberately unconstrained schema in
your own project, review the pointed schema and pass
`--allow-unconstrained=/pointer` for that exact site. The output records the
source SHA-256 and the sites mapped to `JsonValue`.

The included clients cover Casework, Discovery, Document Store,
Evidence, Evidence OpenID4VP, Notifications, Document Generation, Booking, the two BReg
examples, and the default Adapter example (`dhis2-tracker`). The Evidence OID4VCI
module supports back-office credential offers.

For a browser smoke test, serve the built package directory on loopback over HTTP and open
`browser-test.html`. The page uses a fake transport and reports its result in
the page.

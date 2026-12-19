# Base Registry Engine

Base Registry Engine is a small PostgreSQL system of record whose data model and
REST surface are compiled from governed configuration. It is intended for
institutional registries that need reliable writes, history, access control,
and a safe way to evolve their schema without building a bespoke service.

Start with the [standalone examples](examples/README.md) for the current
Record type, Action, and Proposal model and its runnable PostgreSQL journeys.
The canonical projects include their local clients, journeys, and resumable scenarios.

The runtime has no built-in business, facility, authority, permit, or asset model.
A Record type, relationship, route, field, access profile, and event exists only
when an active Registry package declares it. For example, an establishment's
assignment to its operating business is an ordinary configured relationship.

BReg authoring uses `recordTypes` and `recordType`; `manifestProjection.entities`
keeps Registry Manifest vocabulary, and the record envelope carries the same
Record type as `recordTypeId` in the independent Registry Record contract.

The product starts with two executables:

- `breg` loads one verified package and serves its configured REST
  API against PostgreSQL.
- `bregctl` is deterministic tooling for authoring, checking,
  packaging, applying, and verifying Registry configuration.

AI-assisted authoring remains outside the production authority boundary. It
may propose configuration and run deterministic checks, but it cannot bypass
package review or the separate migration database role.

## Start a development run

Use `rstack` 0.60 or later with the BReg component installed and Docker running.
From an empty directory, create a register and search it as two officers.

```sh
rstack breg init contacts
cd contacts
rstack dev start
rstack breg list contacts --as editor
rstack breg list contacts --as foreign-editor
```

The first officer sees **Example contact** in `zone-a`. The second sees no
contacts because `rowBoundaries` limits each officer to their own district.
Run `rstack dev stop` in `contacts` to stop the services and keep the data.
Run `rstack dev start` there to resume.

## First-hour local quickstart

Use the adopter guides for authoring, local evaluation, and operation.

- [Build a registry with Base Registry Engine](../../docs/site/src/content/docs/explanation/configuration-defined-registry.mdx)
- [Create and query your first registry](../../docs/site/src/content/docs/tutorials/first-breg.mdx)
- [Change a registry with an Action](../../docs/site/src/content/docs/tutorials/change-a-registry-with-an-action.mdx)
- [Query a spatial registry from QGIS](https://docs.registrystack.org/configure/breg-spatial-queries/)
- [Author a registry project](../../docs/site/src/content/docs/configure/breg.mdx)
- [Deploy and operate a registry](../../docs/site/src/content/docs/operate/breg.mdx)
- [Base Registry Engine configuration reference](../../docs/site/src/content/docs/reference/breg-configuration.mdx)
- [Base Registry Engine API reference](../../docs/site/src/content/docs/reference/breg-api.mdx)

### Run the quickstart script from a source checkout

Run the script from the repository root.

```bash
products/breg/quickstart/run.sh
```

The script builds `rstack`, `breg` and `bregctl` with Cargo. Pass `--installed`
only if all three commands are on `PATH`. A managed installation exposes only
`rstack`.

The quickstart uses `bregctl init` to create a small generic
Registry project, replaces its package identity with a local one for the
disposable package, checks it, starts disposable PostgreSQL and the pinned stock
ThunderID issuer on loopback, activates an unsigned local package, obtains a
short-lived token, POSTs one record, and GETs that record back. Generated
configuration, keys, tokens, package artifacts, logs, and database URLs stay under
`products/breg/quickstart/.run/`, which is ignored by Git and
created owner-only.

Leave the quickstart terminal running, then use the printed record id in a
second terminal:

```bash
products/breg/quickstart/query.sh get <record-id>
```

The query helper reads the bearer token from an owner-only token file. It does
not put the token on the command line or print it. For a non-interactive local
smoke, run:

```bash
products/breg/quickstart/run.sh --smoke
```

To verify only the checked quickstart structure without Docker or network, run:

```bash
products/breg/quickstart/self-test.sh
```

This route is intentionally local-only: a run-scoped test issuer, loopback HTTP, disposable PostgreSQL, and an unsigned local package.
It is the first-hour learning path, not a shortcut around production package
review, operated database roles, TLS, migration review, or secret custody.

### Choose a starter

For a local run that needs no checkout, Python launcher, or shell
script, `rstack dev` starts a project against installed binaries and Docker
PostgreSQL from a `dev.yaml` plan. [Run a project with rstack dev](https://docs.registrystack.org/configure/run-a-project-with-rstack-dev/)
describes it, and [examples/minimal](examples/minimal/README.md) shows a plan
for a BReg project.

`rstack breg init <destination>` writes the complete [minimal directory](examples/minimal/README.md).
Use `--template facility-registry` for the complete [facility project](examples/facility/README.md).
Both are ordinary authored projects. A project's development journeys are requests in a
journey file that its `dev.yaml` names, and `rstack dev start` sends them once
the registry is running. `rstack breg init <destination> --from publicschema` derives
a new project from the PublicSchema reference model snapshot pinned in
`crates/registry-linkml`, either from the shipped `household` starter
selection (`--selection-preset household`) or from an authored selection document
(`--selection <file>`); without either flag the command asks which concepts
and properties to select at the terminal. [Follow a facility
registration](https://docs.registrystack.org/configure/breg/#follow-a-facility-registration), [Native persisted field
patterns](https://docs.registrystack.org/configure/breg/#check-field-values), and [Current membership
access](https://docs.registrystack.org/configure/breg-access/) describe modeling patterns a derived or starter
project can build on. An action handler can also be a WebAssembly module:
[WASM action handlers](https://docs.registrystack.org/configure/breg-wasm-action-handlers/) covers what ships, the
server-compatibility contract, operator configuration, and the upgrade and
rollback paths.
For institution-facing record numbers and codes, [Generated business
identifiers](https://docs.registrystack.org/configure/breg/#generate-business-identifiers) explains sequences, random codes,
uniqueness scopes, and migration from retained values.

## Start from your own model

If you already have a LinkML model or a JSON Schema, give `--from` one local
file. Choose a new directory for each project. For example, save this LinkML
model as `directory.yaml`.

```yaml
name: directory
imports: [linkml:types]
classes:
  Office:
    slots: [office_code, label]
slots:
  office_code: { range: string, identifier: true }
  label: { range: string, required: true }
```

```sh
rstack breg init directory --from directory.yaml
rstack breg check directory --deny-warnings
```

For JSON Schema, save a single object schema as `office.json`.

```json
{
  "title": "Office",
  "type": "object",
  "properties": {
    "label": { "type": "string" },
    "status": { "type": "string", "enum": ["open", "closed"] }
  },
  "required": ["label"]
}
```

```sh
bregctl init offices --from office.json
bregctl check offices --deny-warnings
```

Both commands work offline. The input must be a regular file of at most
1 MiB. The selection flags apply only to `--from publicschema`.

- **LinkML** (`.yaml`, `.yml`, `.linkml`) generates a Record type for each
  concrete class. Use top-level slots, single inheritance with `is_a`, fixed
  enums and single references with one concrete target. Only `linkml:types`
  may be imported. Move inline attributes into named slots. Mixins,
  `slot_usage` and custom constraints are refused.
- **JSON Schema** (`.json`) generates one Record type from the title, or
  `Record` when omitted. Use up to 256 named properties with string, integer,
  number or boolean types, date or date-time strings, string enums and arrays
  of these values. Use `required` to name mandatory properties. The reader
  accepts the draft-07 and 2020-12 dialects for this subset. It refuses
  references, nested objects, unions and extra validation keywords.

Review the resulting `registry.yaml` before loading records. Each Record needs
a unique string code. LinkML can name its identifier, otherwise the generator
adds one. Record and field names use kebab case. Strings, decimals and lists
have BReg bounds. Lists use an object with a `values` array. Enums are closed
and limited to 300 codes. All Records and fields start as `restricted`. The
example operator can still read all fields and rows, so check its scopes,
purposes and row boundaries with the registry owner.

Keep the original file. The generated README records its SHA-256 digest.
To incorporate a model change, derive a fresh directory, compare it with the
previous output and reconcile your local edits before running `bregctl check`.

## Build, run, and test

BReg is part of the Registry Stack Cargo workspace. Build both executables
from the repository root:

```bash
cargo build --locked -p registry-breg -p registry-bregctl --bins
```

As a build prerequisite for running the deterministic contract checks, install
the locked `docs/site` dependencies once with Node 24.11.0 (or later), then run
the contract checks and the Rust tests:

```bash
npm --prefix docs/site ci --ignore-scripts
products/breg/scripts/check-contracts.sh
cargo test --locked -p registry-breg -p registry-bregctl
```

Tests that reach SQL, migrations, revisions, or authorization need a real
PostgreSQL database; `AGENTS.md` lists the commands for each kind of change.
The operator lifecycle (check, test, package, plan, apply, serve) is documented
in [Deploy and operate a registry](https://docs.registrystack.org/operate/breg/), and the
authoring side in [Author a registry project](https://docs.registrystack.org/configure/breg/).

Base Registry Engine owns typed configured storage, generated REST contracts,
authorization, record revisions, audit ordering, idempotency, outbox creation,
and governed migrations. It does not provide a UI, GraphQL, workflow,
eligibility, payment, identity matching, SQLite support, a multi-registry
control plane, or runtime code plugins. PostgreSQL is the sole Version 1
database, and the administrator installs `btree_gist`.

## Directory map

- `acceptance/`: authored projects that exercise the compiler and binary
  against real PostgreSQL.
- `contracts/`: the machine-readable delivery catalog.
- `evidence/`: the reviewed registry, starter project, and proof for the
  Evidence lookup export.
- `examples/`: the canonical standalone projects, `bregctl init` starters, and
  the webhook receiver.
- `fixtures/`: compiler and runtime test fixtures.
- `generated/`: committed generated schemas and fixture outputs; regenerate,
  never hand-edit.
- `loadtest/`: load-test projects and scale notes.
- `quickstart/`: the scripted first-hour local path.
- `scripts/`: contract, generation, and PostgreSQL test scripts.
- `wasm-handler-sdk/`: the SDK for WebAssembly Action handlers.

## Guides on the docs site

- [Corrections and historical queries](https://docs.registrystack.org/configure/breg-history/)
- [Subject-facing access logs](https://docs.registrystack.org/operate/breg-access-log/)
- [Events and hooks](https://docs.registrystack.org/operate/breg-webhooks/)
- [Point queries and QGIS](https://docs.registrystack.org/configure/breg-spatial-queries/)
- [Immediate Actions](https://docs.registrystack.org/configure/breg-actions/)
- [Record timers](https://docs.registrystack.org/configure/breg-record-timers/)
- [Proposal configuration](https://docs.registrystack.org/configure/breg-proposals/)
- [Consent-gated reads](https://docs.registrystack.org/configure/breg-consent/)
- [Membership access](https://docs.registrystack.org/configure/breg-access/)
- [Delegate invitation codes](https://docs.registrystack.org/configure/breg-delegate-invitation/)
- [Statistical datasets](https://docs.registrystack.org/configure/breg-statistics/)
- [Task grants for governed writes](https://docs.registrystack.org/reference/breg-task-grants/)
- [Citizen MCP gateway](https://docs.registrystack.org/configure/breg-mcp/)
- [Event records](https://docs.registrystack.org/configure/breg-event-records/)
- [Portable metadata contract](https://docs.registrystack.org/reference/breg-api/)
- [Evidence lookup exporter](https://docs.registrystack.org/configure/breg-evidence/)
- [ODRL export](https://docs.registrystack.org/configure/breg-access/#export-read-permissions-as-odrl)
- [Security model](https://docs.registrystack.org/security/breg/)
- [Record timers and the future-activation example](examples/future-activation/README.md)

## Product contracts

The files in `contracts/` are the authoritative machine-readable delivery
catalog. They deliberately distinguish a `planned` invariant from an
`enforced` one. A planned row records a concrete threat and future refusal but
does not pretend that a test exists. The implementation change that enforces
it must add one resolving negative executable test in the same patch.

The projects under `acceptance/` are authored configuration inputs for the same
compiler and binary. The five baseline fixtures cover asset/site placement,
business establishments, facility inspections, environmental facilities, and
legal-entity registrations. The canonical [native projects](examples/README.md) exercise generated
CRUD, immediate multi-record Actions, and reviewed or no-review Proposals. These are not generated output or implicit
runtime models. The real-PostgreSQL pilot test executes the baseline fixtures,
while the public-binary adopter workflow proves activation, authenticated
data access, an additive upgrade, failure recovery, and unchanged server bytes
for the asset project. See [Proposal configuration](https://docs.registrystack.org/configure/breg-proposals/)
for the approval workflows.
For bounded institutional-agent authority and current-status checks, see
[task grants for governed writes](https://docs.registrystack.org/reference/breg-task-grants/).
For a chat assistant that reads a citizen's own data and prepares a
Proposal draft the citizen submits themselves, see the
[citizen MCP gateway](https://docs.registrystack.org/configure/breg-mcp/).
The separate `household-history` fixture proves correction batches and retained
snapshot answers through the same compiler and runtime.
The additional `spatial-service-sites` project covers governed Point queries
and the QGIS installation-client path described in
[Point queries and QGIS](https://docs.registrystack.org/configure/breg-spatial-queries/).
The [person-registration-rhai project](acceptance/person-registration-rhai/README.md)
combines a persisted native identifier pattern with an input-only immediate Rhai
handler, declared business refusal, coordinated creates and an optional patch.
See [native string patterns](https://docs.registrystack.org/configure/breg/#check-field-values) for stored integrity rules.
Its synthetic CLI cases assert computed effects and its PostgreSQL journeys
verify stored values and existing action authority and concurrency contracts.
For current native Proposal context pairing and independent application authority,
use the [canonical Casework review](../casework/examples/canonical-review/README.md).
The status service and human context reader have separate purpose-specific grants.
The [committed product events](../coordinator/examples/product-events/README.md)
journey shows record and Action effects starting independently authorized
Coordinator work through the shared signed event contract.

After installing the build prerequisite in [Build, run, and test](#build-run-and-test),
run the current deterministic contract checks with:

```bash
products/breg/scripts/check-contracts.sh
```

Run the durable receiver's independent behavioral tests with:

```bash
python3 products/breg/examples/webhook-receiver/test_receiver.py -v
```

The [receiver example](examples/webhook-receiver/README.md) provisions no registry
or issuer. It demonstrates durable acceptance independently of BReg deployment.


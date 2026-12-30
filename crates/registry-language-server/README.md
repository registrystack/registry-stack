# Registry Stack language server

`registry-language-server` adds Registry Stack project semantics to YAML and JSON documents through the
Language Server Protocol. The same binary offers a versioned, read-only JSON query for local tools.
Clients opt in by checking the installed executable and its capabilities. Registry Stack provides
no desktop editor integration for this server. Schema validation through a stock YAML language
server remains separate (`evidencectl tooling editor`).

The server provides go to definition, find references, workspace symbols, document
symbols, completion and hover on the names one document writes and another spells back, and errors
for missing, duplicate, or ambiguous references. It deliberately leaves syntax, schemas, mapping-key
completion, and formatting to the editor's existing language servers. Product
schemas and their owning validators remain in the public Registry Stack repository.

## Document families

The server reads product authoring surfaces and keeps their indexes apart. Each root belongs to exactly
one family, and a diagnostic names the family that produced it in its `source` field, so a workspace
holding several products can be read without guessing which tool is talking.

| Family | A directory is a root when it holds | Diagnostic source |
|---|---|---|
| Evidence | `evidence.yaml` | `evidence` |
| BReg | `registry.yaml`: `BRegProject` or BReg `apiVersion` | `breg` |
| Casework | `casework.yaml`: `CaseworkProject` or Casework `apiVersion` | `casework` |
| Booking | `booking.yaml`: `BookingProject` or Booking `apiVersion` | `booking` |
| Notifications | `notifications.yaml`: `NotificationsProject` or Notifications `apiVersion` | `notifications` |
| Discovery | `origins.yaml`: `DiscoveryOrigins` or Discovery origins `apiVersion` | `discovery` |
| Manifest | `metadata.yaml` with `kind: ManifestMetadata` or Manifest `apiVersion`, or an explicit project marker | `manifest` |
| Document Generation | `document-generation.yaml`: `DocumentGenerationProject` or Document Generation `apiVersion` | `document-generation` |
| Evidence OID4VCI | an explicit project marker | `evidence-oid4vci` |
| Evidence OID4VP | an explicit project marker | `evidence-oid4vp` |

### Evidence

`evidence.yaml` uses the normalized `EvidenceProject` v1alpha1 model. The server reads the same
project and governed target-authority documents as `evidencectl check`, including unsaved buffers,
and maps shared diagnostic codes, messages, and field positions into UTF-16 editor ranges.
Former question envelopes and inline operation sources are rejected.

| Written in | Field | Resolves to |
|---|---|---|
| `assertionDefinitions` | acquisition `source` and `holderPresented.source` | named `sources` |
| definitions and sources | lookup references | `lookups` |
| definitions | `derive.derivation` | a named `assertion-derive/v1` Derivation |
| `derivations` | `source` | the contained Rhai asset |
| definition outputs | `schema` | the contained schema asset |
| definitions | `fixtures` | the contained fixture asset |
| target authority grants | `definition`, subject `lookup` | project definitions and lookups |
| Derivation release entries | `output` | the calling definition's declared outputs |
| generated TypeScript and Python project types | Source, Derivation, definition and output names | the same normalized declarations |

Navigation, references, completion and hover use these indexed names. Derivation completion offers
only the matching interface. Output names are scoped to the calling assertion definition; private
facts never become output candidates. Generated files are recognized by the shared generator's
header and entry markers, at any contained `.ts` or `.py` path. `evidencectl types` emits
`DerivationBindings` with `evidence-derivation:` markers in both languages.

File completion enumerates bounded contained siblings with the same extension. The language server
indexes Rhai and generated code without executing it. Missing assets are reported at their path
references. Derivation signature diagnostics use the shared pure authoring check.

Hover on a reference names its
resolved declaration and project-relative file. Symbolic links, multiply linked files, paths outside
the project, `secrets/`, and dot-prefixed tooling state are excluded.

### Current product authoring

The additional products use explicit contract-derived declarations and references over the same
syntax index. They add no dependencies on product runtimes. All support definitions, references,
symbols, completion, and hover for their modeled local authoring edges.

| Product | Indexed relationships |
|---|---|
| BReg | Authored modules, record types and extensions, value types, fields including implicit `id`, selectors, constraints, read paths, record and project access profiles, Action inputs/plans/commit guards, Proposal permissions/attachments/review context, review authorities, datasets, vocabularies, and governed function/hook/SQL files. Module assets resolve relative to the module. |
| Casework | Queues, access profiles, teams, review policies with policy-scoped stages, outcomes and inline routing fields, trusted producers and completion hook destinations, read-only context providers and runtime deployment bindings, clocks, calendars and holiday sets, task templates, current fixtures, schema files, and development directory clients. Source namespaces remain opaque external names. |
| Booking | Services/offerings/openings/holiday sets, local location/pool/window records, exception reopening targets scoped to location, and fixture offering names. |
| Notifications | Providers, sender profiles, template identities and version-specific metadata files, access profiles, runtime providers, locale and part names and their Jinja body files, provider scripts, and fixed template schema/sample file symbols. |
| Discovery | Origin, mapping, requirement, and evidence-type-list declarations. External evidence type identifiers are not treated as local references. |
| Manifest | Catalog, dataset, service, distribution, codelist, entity and field names; dataset/service/distribution relationships, entity-scoped identifiers, requirements and evidence lists, and Registry Evidence evaluation profiles. |
| Document Generation | Document identifiers, governed entry/schema files, and locale label files. |
| Evidence OID4VCI | Native configuration section symbols. `tokenClient.privateKeyRef` is a secret reference, not a file path, so it offers no navigation; key contents are never read or indexed. |
| Evidence OID4VP | Native configuration section symbols, client identifier and policy declarations, and the policy `clientIdentifier` reference to a declared client identifier. `signingKeyRef` and `certificateChainRef` are secret references, not file paths, so they offer no navigation; key and certificate contents are never read or indexed. |

For arbitrary Manifest, OID4VCI, and OID4VP configuration filenames, create
`.registry-stack-editor/project.json` containing `{"product":"manifest","document":"config/metadata.yaml"}`
or the products `evidence-oid4vci` or `evidence-oid4vp`. The document must be an existing regular `.yaml` or `.yml` file
inside the project, using a relative path without traversal or symbolic links.
A tool that opens a project with this server may write the marker.

Name scopes follow the owning document contract. A BReg Record field does not complete fields from a
different Record type, and Manifest fields also retain their dataset and entity scope. References to separately
deployed records or remote identifiers do not produce invented missing-local-name errors. Product
validation remains the owning CLI's responsibility; these new indexes report syntax and modeled
local reference errors, rather than claiming full compiler validation. Rhai, Jinja, Typst, SQL, and
private-key contents remain with their native tooling.

For ordinary asset paths, completion can repair a missing filename using contained sibling files
with the same extension. It checks at most 1,024 directory entries and reads no candidate contents.
Private-key references do not enumerate neighboring keys. BReg modules are indexed from the authored
module directory, including modules awaiting a lock entry; `bregctl check` owns lock validation.

## Diagnostics

Most diagnostics this server publishes have severity `Error`. A warning the shared configuration reader raises on an accepted document is published with severity `Warning`. Evidence semantic diagnostics carry what its authoring reader or compiler refuses.
Other products diagnose their explicitly modeled local authoring relationships. Indexing-ceiling
diagnostics explain the editor's operational budgets and do not claim compiler validation.
Shared Evidence parser diagnostics keep their own codes, such as `config.unknown-key` and
`evidence.project.derivation-interface`. Missing asset diagnostics use `evidence.project.missing-*`.

## Discovery

Roots come from the workspace folders the client sends at `initialize`. Nothing is scanned below a
folder. A root deeper in the tree is found when a document inside it opens, by walking up from that
document to the nearest directory that declares a root, and every root discovered that way has to
lie inside one of the declared folders. A session that declares no folders has nothing to contain a
root to and accepts whatever the upward walk reaches; a session whose declared folders do not
resolve on this filesystem accepts nothing.

Only regular files admitted by a family's authoring layout or declared file references are indexed.
Symbolic links, files outside the project root, and unrelated documents are excluded. Evidence
uses bounded per-document and aggregate indexing budgets. The additional products use a 1 MiB editor ceiling per indexed
document. Every root also applies an editor-only aggregate budget of 1,024 indexed documents or 16
MiB across the YAML and JSON documents it parses. A project past either aggregate limit gets one
project-ceiling diagnostic and no partial index, so the editor does not invent unresolved-reference
errors for documents it deliberately left out. Evidence names that rule
`evidence.project.ceiling`. Reduce the
project and save or close a document to retry the complete index. Each document is read and closed
as the scan reaches it, so a session keeps the same handful of descriptors open whatever the size
of the project.

## Parsing

Parsing is tolerant. A document with a syntax error still contributes every symbol and reference the
parser recovered, and reports exactly one syntax diagnostic at the point the parse broke, so an
in-progress edit in one file never blinds the rest of the project. When the shared configuration
reader has already reported that document's syntax, the editor reports the reader's sentence in place
of its own, so the editor and `evidencectl check` name the same break.

## Run

```console
cargo run --locked -p registry-language-server
```

Use `registry-language-server --version` to identify a built binary. The server
version follows the Registry Stack workspace version.

In its default mode, the server communicates over standard input and output and expects the
opened workspace (or a nested directory) to be inside a Registry Stack or Evidence authoring
project.

For a caller-supplied Workspace v1 snapshot, `registry-language-server --workspace-analysis`
reads one `id.registrystack.org/formats/platform/workspace-analysis/v1alpha1` JSON request
from standard input and writes one JSON response. The caller supplies the exact source bytes,
file digests, workspace binding and declarative facts; this mode does not read source paths
from disk. Responses distinguish resolved references and impact from incomplete native or
generated coverage.

`definition` and `references` requests name their subject with exactly one of `target` (an
identity) or `position` (`{"file", "line", "character"}`, zero-based, `character` counted in
UTF-16 code units as in LSP). A position resolves to the narrowest reference or definition token
that contains it; a position with no identity under it answers `"target": null` with empty
results. `position` is refused on `analyze` and `impact`. The `target` echoed in the result is the
resolved identity. Every location in a `definition` or `references` result carries `range`
(`{start, end}` of `{line, character}`, UTF-16, end exclusive) when the file has a precise range
for the pointer. A definition at an empty pointer returns the whole document, and a reference at
an empty pointer (for example a native BReg part) carries no `range`.

The caller authorizes each request before sending it; this process analyzes only the supplied
bytes and retains nothing between requests.

## Offline native queries

Build from the repository root with the pinned Rust toolchain. The native build needs
a C/C++ toolchain, CMake, Go, Perl and libclang. The BReg runtime and
operator tooling features stay off in the standalone build. Node is unnecessary.

The BReg compiler reads the reviewed contracts of an Evidence provider with the types of
`registry-evidence-client` and `registry-evidence-verifier`. These two crates also link an
HTTP client, DNS and the AWS-LC FIPS library, so the program carries that code but uses none
of it: it opens no network connection and checks no signature. This is the only exception.
`products/adapter/scripts/check_dependency_direction.py` names every workspace package the
server may link and refuses a listener, a database client, or another path to that code.

```sh
. scripts/cargo-runtime-library-path.sh
registry_cargo_build "$PWD" --locked -p registry-language-server
server="${CARGO_TARGET_DIR:-target}/debug/registry-language-server"
"$server" --authoring-capabilities
"$server" --authoring-schemas
```

Discovery lists the protocol, build, operations, language support and each bundled
format's entry filename and owner schema URI. The second command returns those
schemas indexed by URI, ready for an offline editor. Match schema directives against
those URIs locally. Never download a schema or enable a project plugin from a directive.
The `schema` question gives local help for supported property keys and scalar values.
The versioned contract includes operations a particular build may lack. Use only
the operations listed by discovery and enabled for the current selection.

### Ask about saved files

A host chooses the trusted binary, sets its working directory to the authorized root
and supplies a relative project entry. Give an agent only the JSON request surface.
The agent cannot choose that root, the executable, a command or additional source bytes.
A standalone BReg project uses the default `registry.yaml` entry.

```sh
cd crates/registry-language-server/tests/fixtures/authoring/licences
"$server" --authoring-query <<'JSON'
{"protocol":"registry-authoring/v1","scope":"local","operation":"schema","requiredCapabilities":["schema"],"position":{"file":"registry.yaml","version":0,"line":52,"character":17}}
JSON
```

This asks about the `minimumLength` key in a synthetic public search profile.
The answer includes the property description and the schema's lower bound of one.
The profile declares four. A schema constraint alone cannot authorize a caller.
For the next question supply the returned `revision` as `expectedRevision`.

Select `service.yaml` to resolve names across its bound projects. A `symbols`
query without a position includes the service declarations and the native
symbols of its indexed projects. For a typed Function reference, pass the
generated `target` to a `definition` query on that same service revision.
For a register, the target's `key` names the bound instance. Its destination
is the registry's `project.id`, which can have a different name. An Action
uses its own key within that instance.

To check both tools together, run this optional offline example from the
repository root with Node 24, Python 3.11 or later, the matching server and
the TypeScript client's locked dependencies already installed.

```sh
npm --prefix clients/typescript run build
python3 -B crates/registry-language-server/tests/authoring_corpus/renewal.py "$server"
```

The host copies selected Medical renewal files and a typed JavaScript
helper to a temporary folder. It prepares declarations from those bytes,
asks the local Node provider about the saved register and Action in each
language and follows each returned target through the native disk query.
It checks the destination tokens and withholds results after a helper or
caller binding changes. No Function runs.

Select the registry to navigate its modules. For module impact,
`moduleDependency` facts give one shortest declared `impactPath` per
dependent module. Cycles do not repeat a module. Coverage stays partial
because the paths describe declarations. Check for `truncated` before using
a bounded result. Selecting `module.yaml` alone offers only local schema help.
Flow symbols, diagnostics and links describe
declarations. Check eligibility separately with Flow.

### Supply a trusted capture

Only an authorized host may supply `--authoring-snapshot`. Send one
`{"request": …, "snapshot": {"selection": …, "basis": …, "files": […]}}`
document over stdin. No request can mix the two modes. The complete snapshot is the
only readable inventory. It may include admitted sibling projects, with paths
relative to the same root. A missing name never triggers a disk read.

* A `source` has a normalized relative `path`, `role`, integer `version`,
  `contentBase64` with the exact UTF-8 bytes in padded standard Base64 and
  `sha256` with the 64 lowercase hex digits of their SHA-256.
* An `asset` or `absent` entry carries only its path and role. These record a
  permitted name or a known removal. No contents are available.
* Select `saved`, `editing` or `review` according to the bytes supplied. Review
  means the host supplied the staged candidate. It conveys no checker verdict.
  Do not send credentials, operator secrets, live rows, private keys or
  files beyond the user's selection.

A name that looks private is never part of a capture: a dot-prefixed name, a
`secrets` or `node_modules` folder, a name with a space at an end, or a file
ending in `.key`, `.pem`, `.p12` or `.pfx`. A disk query leaves such a file out.
If a declaration names such a file, or a project document has such a name, the
answer is partial with `file-name-withheld`.

A locked BReg module can depend on Rhai plans, hook scripts and derived SQL. To verify
its digest the host must already be authorized to supply the exact bytes
of those files as sources. A filename is enough for path navigation only.
When the disk or snapshot inventory lacks required bytes, access evidence
can be partial and the compiled comparison unavailable. Use the normal
BReg project checks to verify the complete project.

The source revision covers the selected entry and the sorted paths, roles and
exact source digests. Equal source inventories have equal revisions across
transports. Scope, basis and document versions are checked separately. A disk
cursor uses version zero. A capture cursor uses its source's version. Both count
zero-based UTF-16 line positions with exclusive range ends. Count a leading BOM
as one code unit, an astral character as two and each CRLF or LF as one line
break. Use line-relative columns in editors that normalize separators.

On a change of selection, access, cursor, version or dependency, discard pending answers and
refresh the question. Recheck the active authorization before using a result.

### Prepare a Function or review a change

Only a trusted host can use the optional actions listed under `hostActions`.
Each accepts a single JSON object on standard input with `protocol` set to
`registry-authoring/v1`. Use the same admitted snapshot format and limits
as for source questions. Keep these commands separate from cursor requests.

- For a Function load or refresh, send `snapshot` to `--authoring-prepare`.
  Include the service declaration, the register sources, their checked
  modules and every file those declare: Rhai plans, hook scripts, derived
  SQL and Evidence contracts. The `revision` covers the whole capture.
  The sorted `dependencies` list names only the service and source files
  consumed to prepare its declared registers. A register can still supply
  types after a Function loses access. Use the Function's `products` and
  `serviceProducts` to determine which client members to expose. `members`
  gives the generated client member of each product those two name, so a host
  does not derive it from the name.
  The generator also receives each Function's declared collection names,
  connection names and kinds, and secret binding names. No values, connection
  endpoints or webhook credentials are needed. Keep this input in the host.
  Pass the checked bindings and generated OpenAPI to the
  matching [TypeScript client](../../clients/typescript/README.md). Drop
  the result when an input changes. No application code runs.
- For a reviewed change, send `before` (saved) and `after` (review) to
  `--authoring-review`. Both must select the same register or service.
  Verify both returned revisions. This compares compiled record profiles
  or declared Function access. Changes to consent recipients and validity
  carry the BReg review decision without listing clients or group members.
  Coverage remains partial because these declarations cannot identify
  existing consents affected by the change. The `possible`
  entries point to changed query contracts through their profile and record
  type, or to Functions through a changed role, product or profile. These
  paths describe declarations only. The comparison cannot determine runtime
  use, cover every product policy or authorize a save.
  A register answer classifies record profiles and consent only. Any other
  difference that can matter for access, such as an Action, a dataset, a hook
  or a rule that withholds a record, makes the answer partial. What a caller
  can read is then `unknown`, unless a profile already shows a change. Labels,
  descriptions, versions and the source revision give nobody access.
  If coverage is partial, show the gap. A missing comparison is unknown.

### Limits in a large service

A question about one Function, role or profile has the same answer whatever the
number of other Functions, roles and projects in the service. A question that
reaches more than one answer can hold gets the first part, with `partial`
coverage and the reason `result-limit` or `truncated`. Narrow the question to
one name to see the rest.

| Limit | What a client sees |
|---|---|
| 2,000 locations in one answer | `partial`. The list of a large service's symbols, or of every use of one register, is cut. |
| 64 access facts in one answer | `partial`. A field, role or register question about many Functions is cut. |
| 32 action scripts read for the references to one name | `partial` with `plan-analysis-limit`. |
| 8,192 entries or 16 MiB in the selection | `unavailable` with `limit`. Each Function has one entry file, so 2,000 Functions leave an average of 8 KiB for each file. |
| 1 MiB in one source | `unavailable` with `limit`. This includes `service.yaml` and each `registry.yaml`. |
| 32,767 lines in one source | `unavailable` with `limit` for access. Native diagnostics report a syntax error that is not in the file. Write short lists on one line. |
| 1,024 documents or 16 MiB in one project | `unavailable` with `limit`. |
| 32,768 operations over the providers of one Flow project | `unavailable` with `limit`. |
| 5 seconds for one question | The error `unavailable`, without `limit` and without a partial answer. |
| 8 registers in one `--authoring-prepare` request | The error `limit`. |
| 256 changes in one `--authoring-review` answer | `partial`. |

### Interpret results

The [v1 schema](schemas/authoring-v1.schema.json) defines the stdin and stdout
documents. The byte limits are 64 KiB for a disk question, 32 MiB for a capture,
1 MiB per source, 16 MiB of source across 8,192 entries and 4 MiB per answer.
Product checks can impose smaller limits. The process bounds a query to five
seconds and at most 2,000 result items. Read the numbers of an installed build
from `limits` in its capabilities. The binary emits no raw parser errors or
source snippets. It does not run a project, grant access, check a real caller,
write edits or contact an external model.

Check the `protocol` before decoding a result. Use `requiredCapabilities` to
require features. Incompatible versions and invalid payloads exit with status 1
and a value-free `error.code` and `error.recovery`. The host should select a
compatible build and keep ordinary editing available. A change of protocol
meaning requires a new major. A client must understand the status and all
features it uses before offering an answer.

An access fact shows the value of a fixed row condition only if it is `true`,
`false`, `active` or `inactive`. Any other value is withheld and reported as a
gap. A handler is `empty` if its file is blank or holds only `export {}`.
Only BReg grants are read. If a name in the service reaches another product,
the answer names it as a gap, such as `casework-access-not-analysed`.

Use `enabled` for this selection and `coverage.relationships` for the kinds of
evidence searched. Only `complete` can mean a complete empty result within that
scope. A `partial` answer can include useful findings and always reports limits.
An `ambiguous` answer requires a more precise selection. A `stale` answer calls
for fresh inputs. An `unavailable` answer cannot support a conclusion. An empty
revision means no source capture was available. A location identifies its provider
and relationship. Completion edits supply the replacement range and insertion
text. Diagnostics include the origin and recovery. Treat project identifiers as
data and keep policy decisions with their owners.

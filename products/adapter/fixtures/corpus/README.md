# Adapter bad-authoring corpus

One minimal, self-describing workspace per refusal code in the Adapter
authoring surface. `adapterctl check` must refuse every `bad/` member with
exactly its expected code, and must pass the `base/` control with zero
findings. The corpus lives at `products/adapter/fixtures/corpus/`; this
file is its manifest.

## Layout

- `base/` is the clean control: profile, pack, and project that pass with
  zero findings. Any change here is a regression in the checks or reader.
- `bad/<code>/` is one member per code. The directory name IS the expected
  code, except the six suffixed members: the reader-level members
  `config.unknown-key-predicate` and `config.unknown-key-redelivery` both
  expect `config.unknown-key`, and `config.missing-key-project`,
  `config.invalid-value-token-endpoint`, and
  `adapter.runtime.insecure-origin-token-endpoint` expect the code their
  name starts with (the last one because the plain code's directory is
  taken by the binding-origin member), and
  `adapter.profile.response-envelope-uncompilable-null-slot-in-array`
  (the plain code's directory holds the array-shapes member).
- Each member carries `profile.yaml`, `pack.yaml`, and `project.yaml`
  (plus `scripts/`, `queries/`, or `fixtures/` where the defect needs
  them, and `runtime.yaml` where the expected code is a runtime or auth
  code). The fifteen `adapter.job` members with a `job.yaml` (the three
  `profile-*` members, `route-unknown`, the two `destination-*` members, and the nine
  `projection-*`, `trigger-*`, and `call-budget` members) carry their
  defect in the job definition, which the job compiler's `check_job`
  refuses over the pinned pack beside it, while the workspace itself
  stays clean.
- Every file's header comment names the expected code, the defect, and
  the exact `adapterctl check` invocation.
- Every `profile.yaml` and `pack.yaml` declares `version: "1"`; every
  `project.yaml` pins the sibling artifacts by `id`, `version`, and the real
  `sha256` of their bytes. If you edit an artifact, recompute the pins:
  `shasum -a 256 profile.yaml pack.yaml`.
- Every fixture entry names the profile operation it exercises
  (`operation: cases-get`).

## Running

One member:

```bash
target/debug/adapterctl check products/adapter/fixtures/corpus/bad/<code>/project.yaml
# runtime and auth members add:
#   --runtime-config products/adapter/fixtures/corpus/bad/<code>/runtime.yaml
```

The whole corpus (from the repository root):

```bash
for project in products/adapter/fixtures/corpus/base \
    products/adapter/fixtures/corpus/bad/*/; do
  name="$(basename "$project")"
  flags=()
  [[ -f "$project/runtime.yaml" ]] && flags+=(--runtime-config "$project/runtime.yaml")
  echo "=== $name"
  target/debug/adapterctl check "$project/project.yaml" "${flags[@]}" || true
done
```

`base/` prints `Authoring check passed.`; every `bad/` member refuses. On
macOS, source `scripts/cargo-runtime-library-path.sh` first.

## Member map

Codes are grouped by the artifact that carries the defect. "Layer" is who
refuses: reader (the platform YAML reader, before any check runs), checks
(the core authoring checks), or tool (adapterctl's own verification: the
digest pins and the GraphQL query-file checks). Route findings report
once at the authored position: `/routeTemplates/N` when the defect sits
in a template body,
`/routes/{id}` otherwise, so every member refuses with exactly one
finding per code. The corpus holds 196 members.

`base-job/` is the clean governed-ingestion control:
a pack whose source route polls a bounded `file` endpoint through
`pollEnrich`, beside a matching `AdapterJob` definition and job runtime.
The workspace passes `adapterctl check` with zero findings and the job
passes `adapterctl job check`.

### Job members `[ingestion]`

The job-only codes live in the core crate's `job.rs` vocabulary (the
`JobCode` enum), beside the job model they police; the corpus runner
reads the authoring codes from `diagnostics.rs`, so wiring these members
into the sweep also teaches it the `job.rs` registry.

| Member | Defect | Expected code | Layer |
|---|---|---|---|
| `adapter.job.component-facade-refused` | The bound template sends to `postgres:ledger`, a job component the facade path must never reach | `adapter.job.component-facade-refused` | checks |
| `adapter.job.poll-facade-refused` | The bound template carries a `pollEnrich` step | `adapter.job.poll-facade-refused` | checks |
| `adapter.job.send-component-refused` | The bound template sends to `file:submissions`; a job source is read through `pollEnrich`, never sent to | `adapter.job.send-component-refused` | checks |
| `adapter.job.source-scan-required` | The source route declares `nextRecovery` but no `scan` | `adapter.job.source-scan-required` | checks |
| `adapter.job.source-recovery-required` | The source route declares `scan` but no `nextRecovery` | `adapter.job.source-recovery-required` | checks |
| `adapter.job.source-edits-required` | The source route declares `scan` and `nextRecovery` but no `edits` | `adapter.job.source-edits-required` | checks |
| `adapter.job.source-edits-unknown` | The source route declares `edits: sweeping`, outside the closed ordered-and-rescan set | `adapter.job.source-edits-unknown` | checks |
| `adapter.job.source-rescan-delay` | The source route declares `edits: rescan` with no `rescanDelaySeconds`; the same code refuses a delay beside `ordered` and a delay outside its 60-to-86400 range | `adapter.job.source-rescan-delay` | checks |
| `adapter.job.source-id-collision` | The source route id collides with the `find-cases` template id | `adapter.job.source-id-collision` | checks |
| `adapter.job.source-bound-refused` | The binding names the source route id (co-fires `adapter.project.unknown-route`, whose condition is the strict superset) | `adapter.job.source-bound-refused` | checks |
| `adapter.job.source-called-refused` | The bound template sends to `direct:kobo-submissions` (co-fires `adapter.route.unknown-direct-target`, same reason) | `adapter.job.source-called-refused` | checks |
| `adapter.job.poll-endpoint-unknown` | The source route polls `file:nope` | `adapter.job.poll-endpoint-unknown` | checks |
| `adapter.job.poll-endpoint-kind` | The source route polls `file:dropbox`, but `dropbox` is an `sftp` endpoint | `adapter.job.poll-endpoint-kind` | checks |
| `adapter.job.poll-timeout` | The source route's `pollEnrich` declares no `timeoutMilliseconds` | `adapter.job.poll-timeout` | checks |
| `adapter.job.decoder-unknown` | The source route's poll names `decoder: parquet`, outside the closed set | `adapter.job.decoder-unknown` | checks |
| `adapter.job.poll-key-pointer` | The source route's poll names `decoder: jsonl` but no `keyPointer` to select each row's identity | `adapter.job.poll-key-pointer` | checks |
| `adapter.job.postgres-key-required` | The `postgres` endpoint names no stable result key column | `adapter.job.postgres-key-required` | checks |
| `adapter.job.postgres-query-unpinned` | The `postgres` endpoint names no `queryFile` | `adapter.job.postgres-query-unpinned` | checks |
| `adapter.job.postgres-parameters-required` | A non-PostgreSQL endpoint carries a SQL parameter order | `adapter.job.postgres-parameters-required` | checks |
| `adapter.job.postgres-parameters-unbounded` | The `postgres` endpoint declares 17 ordered parameter names, one past the bound of 16 | `adapter.job.postgres-parameters-unbounded` | checks |
| `adapter.job.postgres-send-members` | A `postgres` send carries `httpMethod`, an HTTP-send member it never takes | `adapter.job.postgres-send-members` | checks |
| `adapter.job.endpoint-response-bound` | The bound facade template's endpoint declares `maximumResponseBytes: 2097152`, above the facade ceiling | `adapter.job.endpoint-response-bound` | checks |
| `adapter.job.route-unknown` | The job names source route `nope`; the workspace is clean, `check_job` refuses over `job.yaml` | `adapter.job.route-unknown` | checks (job) |
| `adapter.job.profile-inconsistent` | The job profile's `maximumPageBytes` exceeds its own `maximumResponseBytes` | `adapter.job.profile-inconsistent` | checks (job) |
| `adapter.job.profile-endpoint-bound` | The job profile is tighter than the HTTP endpoint's declared bound, which its source route reaches | `adapter.job.profile-endpoint-bound` | checks (job) |
| `adapter.job.projection-shape` | The job declares an empty projection block, so no projected field is named | `adapter.job.projection-shape` | checks (job) |
| `adapter.job.projection-bound` | The job's single projected path is 130 characters, over the 128-character bound | `adapter.job.projection-bound` | checks (job) |
| `adapter.job.profile-read-required` | The job omits `profile.read` while its source route polls a file (a route that reaches a file or PostgreSQL reader needs the bounds; one that reads neither may omit them) | `adapter.job.profile-read-required` | checks (job) |
| `adapter.job.triggers-required` | The job declares an empty trigger list, so no pass would ever start | `adapter.job.triggers-required` | checks (job) |
| `adapter.job.trigger-kind` | The job's only trigger names `kind: timer`, outside the closed interval-and-hook set | `adapter.job.trigger-kind` | checks (job) |
| `adapter.job.trigger-bound` | The job's interval trigger declares `delayMilliseconds: 500`, below its 1000 floor | `adapter.job.trigger-bound` | checks (job) |
| `adapter.job.trigger-hook-binding` | A clean `hook` trigger has no runtime authentication and rate binding (the same code refuses a repeated binding) | `adapter.job.trigger-hook-binding` | checks (job) |
| `adapter.job.trigger-hook-path` | A `hook` trigger declares `path: hooks/submissions`, which does not start with a slash (the same code refuses a missing, overlong, empty-segment, dot-segment, non-unreserved or repeated path) | `adapter.job.trigger-hook-path` | checks (job) |
| `adapter.job.trigger-member` | The job's `interval` trigger carries `path`, a member only a `hook` trigger takes (the same code refuses a `binding` on an interval trigger and interval scheduling options on a hook) | `adapter.job.trigger-member` | checks (job) |
| `adapter.job.call-budget` | The job's `maximumUpstreamCalls` is 1, below its source route's worst case of 2 (a loop of two sends) | `adapter.job.call-budget` | checks (job) |

### Asynchronous completion and recovery

These synthetic members keep the profile, initial write, private status route,
and deployment custody aligned. Each refuses with its directory's exact code.

| Member | Defect | Layer |
|---|---|---|
| `adapter.pack.async-status-route-invalid` | The source operation names a missing status route | checks |
| `adapter.pack.async-status-route-reachable` | A normal GET binding independently exposes the private status route | checks |
| `adapter.pack.async-status-route-unsafe` | The status closure contains an idempotent custody processor | checks |
| `adapter.profile.async-status-path-collision` | An ordinary concrete GET path collides with the host status path | checks |
| `adapter.project.async-declaration-mismatch` | The binding omits completion while profile and source declare it | checks |
| `adapter.project.reserved-facade-path` | A binding's concrete path is `/health`, which the listener answers itself | checks |
| `adapter.route.resume-invalid` | A safe single-send route carries a resume binding outside an admitted linear write plan | checks |
| `adapter.runtime.async-idempotency-required` | The runtime omits exact-response custody for an asynchronous binding | checks with runtime |
| `adapter.runtime.async-wait-exceeds-retention` | The bounded wait equals, rather than stays below, custody retention | checks with runtime |
| `adapter.runtime.database-required` | The project serves a write and the runtime declares no `database` block, so `adapter serve` would refuse to start | checks with runtime |
| `adapter.runtime.invalid-audit` | The `audit` block writes to a file and names no `path`, so `adapter serve` would refuse to start | checks with runtime |
| `adapter.runtime.public-bind` | The `listener` binds a wildcard address and does not declare `networkExposure: container-private`, so `adapter serve` would refuse to start | checks with runtime |

### Profile members

| Member | Defect | Expected code | Layer |
|---|---|---|---|
| `adapter.envelope.invalid-placeholder` | A `{{bogus` placeholder never closes (co-fires `adapter.profile.response-envelope-uncompilable`, see the note above) | `adapter.envelope.invalid-placeholder` | checks |
| `adapter.profile.unknown-slot` | Response envelope names `bogusSlot`, outside the closed slot vocabulary (co-fires `adapter.profile.response-envelope-uncompilable`) | `adapter.profile.unknown-slot` | checks |
| `adapter.profile.page-size-default-out-of-bounds` | `pageSizeDefault: 500` lies outside the declared 1 to 100 page-size bounds | `adapter.profile.page-size-default-out-of-bounds` | checks |
| `adapter.profile.read-only-method` | `readOnly: true` on a PUT operation | `adapter.profile.read-only-method` | checks |
| `adapter.profile.response-envelope-missing-result-slot` | Response envelope names neither `record` nor `records` | `adapter.profile.response-envelope-missing-result-slot` | checks |
| `adapter.profile.request-envelope-missing-record-slot` | A write operation's request envelope names no `record` slot | `adapter.profile.request-envelope-missing-record-slot` | checks |
| `adapter.profile.problem-envelope-missing-code-slot` | Problem envelope names no `problemCode` slot | `adapter.profile.problem-envelope-missing-code-slot` | checks |
| `adapter.profile.problem-data-field-duplicate` | One problem declares the same data field name twice | `adapter.profile.problem-data-field-duplicate` | checks |
| `adapter.profile.problem-data-field-optional` | A field inside the optional problem data object is itself optional | `adapter.profile.problem-data-field-optional` | checks |
| `adapter.profile.problem-data-fields-empty` | A problem declares an empty `dataFields` list | `adapter.profile.problem-data-fields-empty` | checks |
| `adapter.profile.problem-data-fields-too-many` | A problem declares 17 data fields, one past the bound of 16 | `adapter.profile.problem-data-fields-too-many` | checks |
| `adapter.profile.problem-data-slot-form` | `problemData` is a required slot instead of one optional whole-value slot | `adapter.profile.problem-data-slot-form` | checks |
| `adapter.profile.problem-errors-slot-form` | `problemErrors` is a required slot instead of one optional whole-value slot | `adapter.profile.problem-errors-slot-form` | checks |
| `adapter.profile.problem-data-slot-missing` | A problem declares data fields but the problem envelope carries no `problemData` slot | `adapter.profile.problem-data-slot-missing` | checks |
| `adapter.profile.problem-data-slot-unused` | The problem envelope carries `problemData` but no problem declares data fields | `adapter.profile.problem-data-slot-unused` | checks |
| `adapter.profile.invalid-path` | Operation path `v2/cases/...` carries no leading slash | `adapter.profile.invalid-path` | checks |
| `adapter.profile.unresolved-path-parameter` | Facade path carries `{case_id}`, which the operation's `pathParameters` do not declare | `adapter.profile.unresolved-path-parameter` | checks |
| `adapter.profile.problem-envelope-uncompilable` | Problem envelope carries a `{{record}}` slot, which the problem-envelope derivation refuses | `adapter.profile.problem-envelope-uncompilable` | checks |
| `adapter.profile.response-envelope-uncompilable` | Response envelope is an array whose members derive different shapes | `adapter.profile.response-envelope-uncompilable` | checks |
| `adapter.profile.response-envelope-uncompilable-null-slot-in-array` | Response envelope places a `{{??nextCursor}}` null slot as an array item | `adapter.profile.response-envelope-uncompilable` | checks |

### Pack members

| Member | Defect | Expected code | Layer |
|---|---|---|---|
| `adapter.pack.endpoint-component-invalid` | Endpoint declares component `direct`, not a producer | `adapter.pack.endpoint-component-invalid` | checks |
| `adapter.pack.sqlite-extract-invalid` | SQLite producer omits its reviewed statement and bounds | `adapter.pack.sqlite-extract-invalid` | checks |
| `adapter.pack.graphql-query-required` | `graphql` endpoint names no `queryFile` | `adapter.pack.graphql-query-required` | checks |
| `adapter.pack.reserved-header-name` | `static-api-key` declares the reserved header `Authorization` | `adapter.pack.reserved-header-name` | checks |
| `adapter.pack.invalid-header-name` | `static-api-key` declares the header name `bad=header`, not an RFC 9110 token | `adapter.pack.invalid-header-name` | checks |
| `adapter.pack.transport-refused-header` | The endpoint allowlists `Forwarded`, a header the platform transport owns on a request | `adapter.pack.transport-refused-header` | checks |
| `adapter.pack.duplicate-header-name` | The endpoint allowlists `ETag` and `etag`, the same name twice compared without case, a repeat the reader's exact `uniqueItems` cannot see | `adapter.pack.duplicate-header-name` | checks |
| `adapter.pack.too-many-headers` | The endpoint allowlists 33 request headers, one past the transport's 32-name bound | `adapter.pack.too-many-headers` | checks |
| `adapter.pack.unknown-script` | A route's `rhai` file is not in the digest-pinned inventory | `adapter.pack.unknown-script` | checks |
| `adapter.pack.unknown-template-parameter` | Template body references `{{missing-param}}`, no declared parameter provides it | `adapter.pack.unknown-template-parameter` | checks |
| `adapter.pack.map-parameter-misplaced` | The `map` parameter `{{labels}}` sits inside longer text (`look up {{labels}}`), where an object cannot be rendered | `adapter.pack.map-parameter-misplaced` | checks |
| `adapter.pack.read-support-invalid` | A `read-one` route declares no native identity input | `adapter.pack.read-support-invalid` | checks |
| `adapter.pack.projection-invalid` | An `exact` projection selects by `urn:example:person-number` but keys its records by `urn:example:tax-number` | `adapter.pack.projection-invalid` | checks |
| `adapter.pack.digest-pin-required` | Script file's bytes do not hash to its pin (the pin is valid hex, wrong value) | `adapter.pack.digest-pin-required` | tool |
| `adapter.pack.script-uncompilable` | A pinned script does not parse (missing closing brace; its pin matches the broken bytes) | `adapter.pack.script-uncompilable` | tool |
| `adapter.pack.entrypoint-parameter` | A pinned script's entrypoint takes `record`, not the `exchange` the slot passes; the script parses and hashes to its pin | `adapter.pack.entrypoint-parameter` | tool |
| `adapter.pack.graphql-query-invalid` | The pinned query file does not parse as a GraphQL document (its pin matches the broken bytes) | `adapter.pack.graphql-query-invalid` | tool |
| `adapter.pack.graphql-operation-unknown` | The graphql endpoint names operation `FindCases`, which its pinned query file does not declare | `adapter.pack.graphql-operation-unknown` | tool |
| `adapter.pack.graphql-operation-required` | A graphql endpoint pins a query file but omits `operationName` | `adapter.pack.graphql-operation-required` | checks |
| `adapter.pack.graphql-operation-kind-mismatch` | The pinned operation is a mutation, but the endpoint operation declares `graphql: query` | `adapter.pack.graphql-operation-kind-mismatch` | tool |
| `adapter.pack.code-map-entry-not-scalar` | One code-map entry is an object rather than a whole JSON scalar | `adapter.pack.code-map-entry-not-scalar` | checks |
| `adapter.pack.code-map-unreferenced` | A declared code map is referenced by no conversion step | `adapter.pack.code-map-unreferenced` | checks |
| `adapter.pack.handoff-invalid` | A facade route template uses a handoff reserved for Evidence source reads | `adapter.pack.handoff-invalid` | checks |

`adapter.route.nesting-depth-exceeded` has no corpus member: it fires when
the worst-case walk saturates past the reader's depth bound, and a YAML
document nested that deep is refused by the reader first with
`yaml.too-deep` (both bounds are the same 128-level constant), so no
member can reach it from authored files.
Every code with an emitting check except `nesting-depth-exceeded` carries
exactly one member, and the sweep over all of them must stay green before
this corpus is relied on as a gate.

One structural co-fire is accepted: `adapter.project.unknown-route`'s
condition (a binding whose route id has no steps) is a strict subset of
`adapter.project.template-not-instantiated`'s condition (a template ref
that never materializes as a pack route or instantiated route), so the
unknown-route member is refused with both codes at once and its sweep
expectation lists both.

Three more co-fires come from the workspace-level envelope derivation,
which walks every operation's response envelope with the project's
bindings. A profile whose response envelope cannot compile is refused by
its own code and by `adapter.profile.response-envelope-uncompilable`
(`adapter.envelope.invalid-placeholder`, `adapter.profile.unknown-slot`):
the same malformed text trips both. And a binding naming an undeclared
record type (`adapter.project.unknown-record-type`) fails the record-slot
expansion of its operation's envelope, so the derivation code rides along.
All three are inherent: the fault the member tests is the fault the
derivation sees, and their sweep expectations list both codes.

### Project members

| Member | Defect | Expected code | Layer |
|---|---|---|---|
| `adapter.project.unknown-template` | An orphan instantiation references no declared template | `adapter.project.unknown-template` | checks |
| `adapter.project.unknown-template-parameter` | Instantiation supplies parameter `bogus`, undeclared by the template | `adapter.project.unknown-template-parameter` | checks |
| `adapter.project.parameter-type-mismatch` | Instantiation binds integer parameter `page_size` a string | `adapter.project.parameter-type-mismatch` | checks |
| `adapter.project.parameterized-part-unbound` | Profile declares parameterized part `registryIdentifier` and the project gives it no value | `adapter.project.parameterized-part-unbound` | checks |
| `adapter.project.required-parameter-unbound` | Instantiation omits required parameter `program` | `adapter.project.required-parameter-unbound` | checks |
| `adapter.project.pin-digest-mismatch` | Pinned profile digest does not match the profile bytes (valid hex, wrong value) | `adapter.project.pin-digest-mismatch` | checks |
| `adapter.project.pin-version-mismatch` | Pack pinned at version `0.0.1`, pack declares `1` (digest matches the bytes) | `adapter.project.pin-version-mismatch` | checks |
| `adapter.project.duplicate-route-id` | Instantiated route id collides with the pack template name | `adapter.project.duplicate-route-id` | checks |
| `adapter.project.filter-parameter-collision` | Binding's filter names `limit`, which the bound search operation already fills as its page-size parameter; the cursor and declared path parameters are equally taken | `adapter.project.filter-parameter-collision` | checks |
| `adapter.project.access-profile-scopes-empty` | Access profile `case-reader` declares `scopes: []`, which every verified caller would satisfy | `adapter.project.access-profile-scopes-empty` | checks |
| `adapter.project.unknown-operation` | Binding references no declared profile operation | `adapter.project.unknown-operation` | checks |
| `adapter.project.unknown-record-type` | Binding references no declared record type (co-fires `adapter.profile.response-envelope-uncompilable`, see the note above) | `adapter.project.unknown-record-type` | checks |
| `adapter.project.unknown-route` | Binding references no declared route (co-fires `adapter.project.template-not-instantiated`, see the note above) | `adapter.project.unknown-route` | checks |
| `adapter.project.template-not-instantiated` | Binding names the raw template `find-cases`; `templatedRoutes` is empty | `adapter.project.template-not-instantiated` | checks |
| `adapter.project.upstream-budget-exceeded` | Worst case 2 sends (loop bound 2) against a budget of 1 | `adapter.project.upstream-budget-exceeded` | checks |
| `adapter.project.artifact-path` | A project script inventory path contains a parent segment | `adapter.project.artifact-path` | checks |
| `adapter.pack.write-support-invalid` | One source route declares both read and write semantics | `adapter.pack.write-support-invalid` | checks |
| `adapter.project.write-binding-invalid` | Create is selected without a required source binding | `adapter.project.write-binding-invalid` | checks |
| `adapter.project.write-collection-invalid` | The Write Registry contradicts its Read Registry | `adapter.project.write-collection-invalid` | checks |
| `adapter.project.write-contract-invalid` | The Write contract uses HTTP rather than versioned HTTPS | `adapter.project.write-contract-invalid` | checks |
| `adapter.project.consultation-contract-invalid` | The Consultation contract uses HTTP instead of a versioned HTTPS URI | `adapter.project.consultation-contract-invalid` | checks |
| `adapter.project.consultation-input-incompatible` | A lookup schema requires a property the selected source route does not support | `adapter.project.consultation-input-incompatible` | tool |
| `adapter.project.consultation-operation-collision` | Two collection ids collapse to the same public operation-id suffix | `adapter.project.consultation-operation-collision` | checks |
| `adapter.project.consultation-registry-invalid` | A Consultation Registry identifier carries a query | `adapter.project.consultation-registry-invalid` | checks |
| `adapter.project.facade-selection` | The project selects both a configurable profile and the built-in Consultation facade | `adapter.project.facade-selection` | checks |
| `adapter.project.transform-binding-unknown` | A project transformation names an undeclared binding | `adapter.project.transform-binding-unknown` | checks |
| `adapter.project.transform-entrypoint` | A project transformation entrypoint is not a valid bounded function name | `adapter.project.transform-entrypoint` | checks |
| `adapter.project.transform-missing` | A Consultation binding has no project transformation | `adapter.project.transform-missing` | checks |
| `adapter.project.transform-script-unknown` | A project transformation names an uninventoried script | `adapter.project.transform-script-unknown` | checks |
| `adapter.project.transform-uncompilable` | The selected transformation entrypoint does not exist in the pinned script | `adapter.project.transform-uncompilable` | tool |

The Consultation project members select the built-in Consultation facade, so
their required sibling `profile.yaml` is intentionally not selected. The
`adapter.project.facade-selection` member alone selects both forms to exercise
that refusal.

### Route members

| Member | Defect | Expected code | Layer |
|---|---|---|---|
| `adapter.route.unknown-endpoint` | Send names endpoint `nope` | `adapter.route.unknown-endpoint` | checks |
| `adapter.route.unknown-direct-target` | Enrich names `direct:absent-route` | `adapter.route.unknown-direct-target` | checks |
| `adapter.route.direct-cycle` | Internal routes `loop-a` and `loop-b` call each other | `adapter.route.direct-cycle` | checks |
| `adapter.route.direct-depth-exceeded` | 18 chained direct routes exceed the 16-deep bound | `adapter.route.direct-depth-exceeded` | checks |
| `adapter.route.do-try-clause-required` | A `doTry` step declares neither `doCatch` nor `doFinally` | `adapter.route.do-try-clause-required` | checks |
| `adapter.route.from-not-direct` | A route consumes from `http:cases`, not `direct:` | `adapter.route.from-not-direct` | checks |
| `adapter.route.maximum-items-required` | Split declares no `maximumItems` | `adapter.route.maximum-items-required` | checks |
| `adapter.route.non-safe-send-in-split` | POST inside a split with `stopOnException: false` | `adapter.route.non-safe-send-in-split` | checks |
| `adapter.route.maximum-iterations-required` | Loop declares no `maximumIterations` | `adapter.route.maximum-iterations-required` | checks |
| `adapter.route.loop-count-above-bound` | Loop count `5` exceeds `maximumIterations: 2` | `adapter.route.loop-count-above-bound` | checks |
| `adapter.route.multiple-non-safe-sends` | One `idempotentConsumer` guards two POST sends | `adapter.route.multiple-non-safe-sends` | checks |
| `adapter.route.write-without-idempotency` | Write route's POST sits outside any `idempotentConsumer` | `adapter.route.write-without-idempotency` | checks |
| `adapter.route.redelivery-over-non-safe-send` | Redelivery over a POST send whose endpoint operation claims no `idempotentUpstream` | `adapter.route.redelivery-over-non-safe-send` | checks |
| `adapter.route.uncatchable-clause` | onException names `budget.exhausted` | `adapter.route.uncatchable-clause` | checks |
| `adapter.route.redelivery-without-upstream-send` | Redelivery declared, no upstream send reachable | `adapter.route.redelivery-without-upstream-send` | checks |
| `adapter.route.retry-while-without-redeliveries` | `retryWhile` on a handler or clause with `maximumRedeliveries` 0 | `adapter.route.retry-while-without-redeliveries` | checks |
| `adapter.route.predicate-ambiguous` | `when` clause carries `constant` and `jsonpath` | `adapter.route.predicate-ambiguous` | checks |
| `adapter.route.predicate-language-required` | `when` clause carries no language key | `adapter.route.predicate-language-required` | checks |
| `adapter.route.read-unsafe-send` | Read operation's route reaches a POST send whose endpoint claims no `safeUpstream` | `adapter.route.read-unsafe-send` | checks |
| `adapter.route.error-handler-shape` | `errorHandler` step carries no handler | `adapter.route.error-handler-shape` | checks |
| `adapter.route.empty-exception-list` | onException clause names no error class | `adapter.route.empty-exception-list` | checks |
| `adapter.route.handled-and-continued` | onException clause sets `handled: true` and `continued: true` | `adapter.route.handled-and-continued` | checks |
| `adapter.route.unknown-operation` | POST send names operation `nope`, which its endpoint does not declare | `adapter.route.unknown-operation` | checks |
| `adapter.route.reserved-header-name` | Route sets `Authorization`, a credential header no route may write | `adapter.route.reserved-header-name` | checks |
| `adapter.route.unknown-header` | Route reads `Etag`, which no facade input, engine placement, allowlist, or earlier step places | `adapter.route.unknown-header` | checks |
| `adapter.route.invalid-path` | Send path carries a scheme and authority instead of staying origin-relative | `adapter.route.invalid-path` | checks |
| `adapter.route.invalid-status-code-range` | `okStatusCodeRange: 200-100` runs backwards | `adapter.route.invalid-status-code-range` | checks |
| `adapter.route.path-parameter-mismatch` | Path carries `{{case_id}}`, which no `pathParameters` entry binds | `adapter.route.path-parameter-mismatch` | checks |
| `adapter.route.invalid-header-name` | Route writes the header name `bad=header`, not an RFC 9110 token | `adapter.route.invalid-header-name` | checks |
| `adapter.route.invalid-query-key` | Query key `bad=key` carries an unescaped `=` | `adapter.route.invalid-query-key` | checks |
| `adapter.route.graphql-send-members` | A graphql send carries `httpMethod`, an HTTP-send member | `adapter.route.graphql-send-members` | checks |
| `adapter.route.stop-on-exception-exclusive` | Split sets `stopOnException` beside `errorThreshold` failure accounting | `adapter.route.stop-on-exception-exclusive` | checks |
| `adapter.route.throw-exception-data-undeclared` | `throwException` supplies data, but the resolved problem declares no `dataFields` | `adapter.route.throw-exception-data-undeclared` | checks |
| `adapter.route.circuit-breaker-exception-class` | Breaker `ignoreException` names the uncatchable class `script.budget-exceeded` | `adapter.route.circuit-breaker-exception-class` | checks |
| `adapter.route.code-map-unknown` | A conversion names no declared code map | `adapter.route.code-map-unknown` | checks |
| `adapter.route.convert-shape` | `convertBodyTo` incorrectly names a source property | `adapter.route.convert-shape` | checks |
| `adapter.route.reserved-property-name` | A conversion reads the engine-owned property `AdapterFilters` | `adapter.route.reserved-property-name` | checks |

### Runtime and auth members

These members ship `runtime.yaml`; check them with `--runtime-config runtime.yaml`.

| Member | Defect | Expected code | Layer |
|---|---|---|---|
| `adapter.auth.anonymous-https-conflict` | `anonymousHttps` is present on a `basic` endpoint and credential | `adapter.auth.anonymous-https-conflict` | checks |
| `adapter.auth.anonymous-https-requires-tls` | `anonymousHttps` is present on a plain-HTTP loopback binding | `adapter.auth.anonymous-https-requires-tls` | checks |
| `adapter.auth.kind-mismatch` | `static-authorization` credential on a `basic` endpoint | `adapter.auth.kind-mismatch` | checks |
| `adapter.auth.none-not-loopback` | `none` endpoint reaches a named TLS host with no mTLS identity | `adapter.auth.none-not-loopback` | checks |
| `adapter.runtime.insecure-origin` | Binding on `http://` off the loopback exception | `adapter.runtime.insecure-origin` | checks |
| `adapter.runtime.missing-endpoint` | Runtime binds no endpoint; the pack declares `cases` | `adapter.runtime.missing-endpoint` | checks |
| `adapter.runtime.unknown-endpoint` | Runtime binds endpoint `nope` | `adapter.runtime.unknown-endpoint` | checks |
| `adapter.runtime.insecure-origin-token-endpoint` | Credential `tokenEndpoint` on plain HTTP off the loopback exception (the binding's own base URL stays https) | `adapter.runtime.insecure-origin` | checks |
| `adapter.runtime.unknown-trust-profile` | Binding's `tlsTrustProfile` names a profile no `outboundTls` block declares | `adapter.runtime.unknown-trust-profile` | checks |
| `adapter.runtime.invalid-outbound-tls` | Trust profile's `caBundleFile` is a relative path, not an absolute operator path | `adapter.runtime.invalid-outbound-tls` | checks |

### Fixture members

Fixture files sit in the member's `fixtures/` directory, which
`adapterctl check` discovers beside the project.

| Member | Defect | Expected code | Layer |
|---|---|---|---|
| `adapter.fixture.unknown-endpoint` | Recorded request names endpoint `nope` | `adapter.fixture.unknown-endpoint` | checks |
| `adapter.fixture.unknown-intercept` | Intercept names endpoint `nope`; the suite also declares the intercept its recorded exchange needs, so the refusal names the unknown intercept alone | `adapter.fixture.unknown-intercept` | checks |
| `adapter.fixture.response-schema` | Expected facade response's record violates the derived result schema (`case_type` integer, declared string) | `adapter.fixture.response-schema` | checks |
| `adapter.fixture.unknown-problem-code` | Expected problem entry carries code `cases.spectre`, which no declared problem of the profile answers by class and code | `adapter.fixture.unknown-problem-code` | checks |
| `adapter.fixture.unknown-operation` | Entry names operation `nope`, which the profile does not declare | `adapter.fixture.unknown-operation` | checks |
| `adapter.fixture.credential-recorded` | Recorded read request carries the reserved header `authorization`; a fixture never sees credentials, and replay supplies credentials from the runtime configuration | `adapter.fixture.credential-recorded` | checks |
| `adapter.fixture.empty-upstream` | Entry records no upstream exchange, so a replay of it would hang on a send nothing answers | `adapter.fixture.empty-upstream` | checks |
| `adapter.fixture.uncovered-exchange` | Suite declares only the token intercept, so the entry's plain read send to the declared `cases` endpoint is covered by no intercept | `adapter.fixture.uncovered-exchange` | checks |

### Reader-level members

Four members expect the platform YAML reader's own codes, refused with
path, line, and column before any check runs.

| Member | Defect | Expected code | Layer |
|---|---|---|---|
| `config.unknown-key-predicate` | `bogusKey` beside a valid `jsonpath` predicate | `config.unknown-key` | reader |
| `config.unknown-key-redelivery` | `bogusOption` inside the nested `redeliveryPolicy` | `config.unknown-key` | reader |
| `config.missing-key-project` | The project document omits the required `project` block | `config.missing-key` | reader |
| `config.invalid-value-token-endpoint` | Credential `tokenEndpoint` is not a URL at all | `config.invalid-value` | reader |

## Conventions

- Member workspaces are foreign on purpose: the `case-api` profile serves
  `/v2/cases/{type}/{case_id}` with `case_id` identifiers, proving the
  checks are convention-free. They are also minimal: one endpoint, one
  template, one binding, one defect.
- Credentials are always `secret:` references, never values; example
  origins use the reserved `.example.invalid` names.
- Send paths carry `{{name}}` placeholders bound in `pathParameters`, and a
  template whose send path names a placeholder declares it in its
  `parameters` (required: false), the same name both places. Facade
  operation paths carry single-brace `{name}` templates, and every name is
  declared in the operation's `pathParameters`.
- Query keys are upstream wire names, so the baseline send carries
  `_format` and `filter[region]` and passes (lead-reviewer C24 ruling).
  The control-character clause of the query-key rule is reader-shadowed:
  a control character in any YAML map key refuses at the reader as
  `config.invalid-value` first, so the member carries the unescaped `=`
  half of the rule.
- The wrong pins are valid form, wrong value: the pack script digest pin is
  `sha256:1111…`, the project's profile digest pin is `sha256:2222…`; every
  other member pins real digests and the pinned versions are real.

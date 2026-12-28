# Registry Stack client guidance

This guide covers the product clients, their Node.js and Python bindings, `registry-stack-client`, the unified
native-package facades, and shared `registry-record` DTOs. Apply the owning
product guide as well.

Apply package-specific guidance only when that package is present in the target
checkout. Current package metadata and `release/scripts/client_registry.py`
determine availability and public names; a component listed here is not a claim
that every checkout or release ships it.

## Ownership

| Area | Owns |
|---|---|
| `registry-{breg,casework,coordinator,discovery,evidence,messaging,render,scheduling}-client` | Canonical Rust product HTTP and response contract |
| `registry-evidence-verifier` | Evidence response formats, payload contract, and relying-party verification |
| `registry-documents-client` | Rust Document Store HTTP and response contract, separate from the Rust facade |
| `registry-documents-client-node` | Node.js Document Store binding for local unified candidates |
| BReg, Casework, Coordinator, Discovery, Evidence, Messaging, Render, and Scheduling `-client-node` / `-client-py` crates | Thin napi-rs / PyO3 bindings and language conversion over the Rust decisions |
| `registry-stack-client` | Curated Rust facade for BReg, Casework, Coordinator, Discovery, Evidence, Messaging, Render, and Scheduling, with separate product, record, and auth modules |
| `registry-stack-client-node` | Public `@registrystack/client-node` facade and platform package definitions |
| `registry-stack-client-py` | Public `registry-stack-client` Python metadata and `registry_client` facade, assembled with all native bindings |
| `registry-record` | Neutral Registry Record DTOs and strict envelope decoding, without product authorization semantics |

Each product keeps its own routing, authentication, errors, continuations, and
verification rules. A facade or binding does not invent server capabilities
or unify distinct authority contracts. Shared HTTP/token primitives live in
`registry-platform-httputil`; package inventory and assembly live in
`release/scripts/client_registry.py` and the release tooling.

## Boundaries

- Keep requests explicit and bounded, preserve deployment prefixes, and retain
  product-owned route and query construction. Do not introduce ambient proxy
  use, redirects, automatic pagination, resource following, or retries. The
  one exception is the bounded same-key resend of an idempotency-keyed
  mutation whose outcome is unknown (a timeout or broken exchange after
  sending, or a 5xx answer other than a typed failure the product returns only
  with the attempt rolled back), and never after a 4xx status line:
  `registry_platform_httputil::client::retry_keyed_mutation` owns its loop and
  waits, the BReg, Casework, Coordinator, Messaging, Payment, and Scheduling clients
  expose the count as `with_maximum_mutation_retries` (2 by default, at most 2,
  0 disables), and the resend repeats the caller's exact key, headers, and
  body. The other clients never resend.
  Payment permits resends only for `request_collection`, `record_receipt`,
  and `record_provider_confirmation`. Disbursement submission sends once.
  Use the read-only `disbursement_receipt` lookup to reconcile an unknown result.
  Reads and unkeyed operations are never resent, and
  neither are Casework's review request create and cancel, which go through
  the review client's single exchange. Those six clients treat a connection
  that was never established, a connect timeout included, as a known failure.
  The review client's `mutation_class` does too. The Casework client's
  `mutation_class` is `Ambiguous` exactly when `is_outcome_unknown` holds.
  The one named exception to "no resource following" is the Evidence client's
  status list fetch (`verify_with_status_check`, which `request_and_verify`
  runs). It fetches the list a verified credential's `status` names only when
  that list is an HTTPS URL on the origin of the credential's `iss`, and refuses
  any other before connecting. It sends one GET with
  `Accept: application/statuslist+jwt` and no credential, follows no redirect,
  and reads at most 1 MiB. It never retries or caches. Any other answer leaves the status
  unavailable, never valid.
  Acquire credentials only for operations the product contract protects.
- Scope Rust product clients to one inbound request, including through the
  facade. If you parse headers, take `registry-platform-httpsec` from the
  same source tag as the client and import `registry_platform_httpsec::TraceContext`.
  Pass `TraceContext::from_inbound(headers).as_ref()` to `with_trace_context`.
  The copy forwards one valid v0 `traceparent` on calls and permitted resends,
  never `tracestate`. Missing, malformed or duplicate parents yield `None`.
  `with_trace_context(None)` returns a cleared copy. Neither call changes the
  original. Discard the scoped copy after the request. Never cache it on a
  session, persist the trace with a command or substitute a response trace ID.
  Node.js and Python bindings expose no equivalent option.
- A Node.js binding takes every JavaScript number as `f64`, and refuses one
  that is not a whole number in range before it converts it. N-API converts to
  an integer type without an error: `u32` reads `2 ** 32 + 1` as 1, and `i64`
  reads `1.5` as 1. `.github/scripts/check_napi_numbers.py` checks this.
  PyO3 raises an error for such a value, so a Python binding takes the integer
  type.
- Evidence verification delegates to `registry-evidence-verifier`. Preserve
  request binding and the distinction between verified, raw, unsigned, and
  holder-bound results across language conversions. Portable verifier means
  independent of the service runtime, not unrestricted target support.
- Discovery HTTP response decoding uses client-owned tolerant wire models.
  Ignore additive response fields and valid unknown problem types; validate
  known fields, reject duplicates and unsupported service kinds, and preserve
  bounded, value-free failures. Shared persisted and server models remain strict.
  Discovery selections remain inert public metadata. Structural validation or
  persistence cannot create trust; local acceptance must precede credentials
  and native provider access. Renewal cannot accept changed semantics silently.
- BReg writes require complete caller-filtered metadata bindings tied to the
  client origin, registry, dataset, entity, profile, revision, route, and
  operation. Opaque authority handles must not become caller-constructible
  permissions in a binding. Validate a mutation before token acquisition or
  I/O; never generate its idempotency key, and resend it only through the
  bounded same-key retry. Record ETags and lifecycle-action ETags are distinct.
- The BReg event record view (`id.registrystack.org/formats/breg/event-record-view/v1`)
  is a pure, read-only projection of one record revision, built from the
  caller-filtered event record descriptor in Registry Metadata, the record, and
  evidence the caller supplies. It reads no clock and performs no exchange.
  Recorded time comes only from the creation revision of that record, which
  `event_record_creation_revision` reads as exactly revision 1 and reports as
  absent only for a 403 or 404 answer, which means the caller cannot see that
  revision; every other status is returned as an error. Its compact
  `{recordType, recordId, revision, createdAt}` form retains the response's
  record type so a same-UUID revision of another type cannot supply recorded
  time. Evidence that does not match the record's exact type, identifier, and
  revision is listed as ignored, never merged. Instants are emitted with an
  uppercase `T` and `Z` and the offset the
  registry served (it serves stored timestamps in UTC with `+00:00`); dates stay
  dates. The Rust projection is the single implementation:
  the Node and Python exports (`eventRecordView`, `event_record_view`, and the
  metadata `eventRecordDescriptor` or `event_record_descriptor` accessor) pass
  JSON through it unchanged and add no semantics. The view shape, its status
  words and its error codes are documented in [Event records](https://docs.registrystack.org/configure/breg-event-records/)
  and published as `products/breg/contracts/event-record-view/EventRecordView.schema.json`.
- Document Store calls make a single exchange. Keep the caller's idempotency
  key for the same reservation, grant issuance or operator action. Upload the
  exact bytes against the returned reservation. A download requires the
  expected digest for that version before the binding releases any bytes.
  Keep each caller's token separate, including the recipient's.
- Messaging submissions take a caller-chosen idempotency key; a binding never
  generates one. Only the Rust client's bounded same-key retry resends a
  submission, and a cancellation is never resent. Message, template,
  and version names are checked by the Rust client before any request.
  Bindings add no Messaging semantics: the closed problem catalogue, message
  view, receipt, and template preview come from the Rust client unchanged. A
  429 limit refusal carries the bounded `Retry-After` wait the Rust client
  read; waiting and retrying stay the caller's decision.
- Scheduling hold creation, bookings, reschedules, cancellations and attendance
  updates (`record_attendance`, PUT) take a caller-chosen idempotency key.
  A binding never generates one. Only the Rust client's bounded same-key retry
  resends these commands. Bindings parse
  every instant they send as RFC 3339 before any request and add no Scheduling
  semantics: the closed problem catalogue and the hold, appointment, and
  availability documents come from the Rust client unchanged.
- Coordinator run admission takes a caller-chosen idempotency key and
  `{workflow, workflowRevision, input}`; a binding never generates the key.
  Workflow discovery reads the permitted active contract. Fresh starts pin its revision;
  unknown-admission recovery retains the original revision even after activation changes. Only the Rust client's bounded same-key retry resends an
  admission; listing, status, inspection, reconciliation, same-command retry,
  and cancellation are sent once, and the last two take no key. The
  Coordinator's problem vocabulary is closed but lives in its runtime, which
  no client may depend on: the Rust client holds each answered code to the
  `family.reason` grammar and to its type URI, bindings pass that code through
  unchanged instead of checking it against a catalogue, and the run status and
  inspection documents come from the Rust client unchanged. A run is owned by
  the caller that started it; the client grants no access to the product
  records a workflow touches.
- Preserve strict duplicate-member rejection, bounded responses, product media
  types, trace/Problem validation, and value-free errors. Bindings must not
  expose URLs, headers, payloads, selectors, credentials, or transport chains
  through exception text or debug output.

Make ordinary composition easy through typed product namespaces and existing
HTTP contracts. A language facade should remove packaging and conversion work
from adopters while keeping consequential choices explicit, such as local
trust acceptance and the mutation retry count.

## Verification and generated surfaces

Read the changed client's README where present, its public API documentation
in `src/lib.rs`, and binding package metadata. Start with focused Rust tests,
then affected facade tests from the monorepo root:

```sh
cargo test --locked -p <changed-client-crate>
cargo test --locked -p registry-stack-client
```

For Node bindings, run from the changed `-client-node` directory:

```sh
npm ci
npm run build:debug
npm test
npm run check:types
cmp ../../LICENSE LICENSE
```

These gates leave the working tree clean when `CARGO_TARGET_DIR` is unset or
absolute. napi-rs runs Cargo from the binding's own directory, so a relative
`CARGO_TARGET_DIR` resolves there, once per binding, and builds inside the
tree. `build:debug` builds the addon without writing the committed `index.js`
or `index.d.ts`, and `check:types` generates both into ignored `.check` files and
requires them to match the committed ones byte for byte. When a napi-rs CLI bump
changes that output, `check:types` fails. Run `npm ci && npm run build` in each
of the `-client-node` directories, which rewrites both files with the
pinned CLI (with the shared loader normalizer for Discovery and Render), and
commit every `index.js` and `index.d.ts` together with the bump.

For Python bindings, run from the changed `-client-py` directory, replacing
`<product>` with `breg`, `casework`, `coordinator`, `discovery`, `evidence`,
`messaging`, `render`, or `scheduling`:

```sh
cargo build --locked -p registry-<product>-client-py --lib --features registry-<product>-client-py/extension-module
python3 -m unittest discover -s tests/python -v
cmp ../../LICENSE LICENSE
```

The Python test bootstraps ask `cargo metadata` for the target directory, so a
`CARGO_TARGET_DIR`, absolute or relative to the repository root, needs no
further setup.

On macOS, AWS-LC FIPS is a dynamic library, and System Integrity Protection
strips `DYLD_*` variables from protected executables such as `/bin/sh`, which
`npm test` runs through, and the system `python3`. Prepare the runtime library
path in the shell from the repository root first. The Node test script restores
the path from the helper's `REGISTRY_CARGO_RUNTIME_LIBRARY_PATH` on the child
that imports the addon, and the Python bootstraps preload the same library.

```sh
product=discovery # or evidence, breg, casework, messaging, scheduling, coordinator, render
. scripts/cargo-runtime-library-path.sh
registry_prepare_cargo_runtime "$PWD" --locked -p "registry-${product}-client-node"
(cd "crates/registry-${product}-client-node" && npm run build:debug && npm test)
(cd "crates/registry-${product}-client-py" && python3 -m unittest discover -s tests/python -v)
```

The unified Node.js and Python client roster contains BReg, Casework, Discovery,
Evidence, Messaging, Scheduling, and Coordinator from v0.44.0. Messaging joined
in v0.38.0 and Scheduling in v0.40.0; historical releases retain their own
inventory. To include Document Store in a local Node.js build, pass
`--artifacts node --include-documents` to
`release/scripts/assemble-registry-client-packages.py` after building the
selected addons. The Document Store binding has no Python counterpart and
remains outside the release roster until a first release is assigned.
The Render source binding is held independently and omitted from
default assembly. Add it only with the explicit local-candidate
`--include-render` option. That option does not enable publication or change
the released seven-product roster. Historical source integration may also need `--include-messaging`,
`--include-scheduling`, or `--include-coordinator`; use a release tag to
reproduce its published package.
When changing that assembly,
confirm the facade directories, `sync-registry-client-node.py`, and
`test_assemble_registry_client_wheel.py` are present, then run from the monorepo
root:

```sh
python3 release/scripts/sync-registry-client-node.py --check
cd crates/registry-stack-client-node
npm ci
npm test
npm run check:types
cd ../..
python3 -m unittest release/scripts/test_assemble_registry_client_wheel.py
```

Where this assembly exists, regenerate the Node facade with
`sync-registry-client-node.py` when its source bindings change; do not hand-edit
copied product wrappers. Python assembly
combines the version-selected internal native wheels with the public facade;
the facade directory is not built directly. Follow current release inventory
for publication instead of assuming standalone package instructions apply.
For a checkout without unified native assembly, use the product binding checks
above and its current package metadata.

For changed wire surfaces, use owning product contract gates, including
`products/breg/scripts/check-client-contract.sh`. Evidence
client, verifier, binding, authoring, and language-server source also stays
under Evidence's neutrality checks. Package checks alone do not prove a
changed runtime authorization or disclosure boundary.

## Shared protocol references

[HTTP problems and recovery](https://docs.registrystack.org/reference/errors/) owns the
common envelope, deliberate bodyless/concealed states, meaningful Retry-After,
idempotency guidance and the two pagination families.
[Access tokens](https://docs.registrystack.org/configure/request-an-access-token/) owns the per-resource
verification table. Python `registry_client.auth.PrivateKeyJwt` is the same
canonical provider as the compatibility BReg entry point; configure one
instance per resource. A facade grants no shared bearer authority.

# Registry Adapter product

This directory owns the Adapter product contract and the product-local
verification scripts. Read the workspace `AGENTS.md`, this file,
`README.md`, and the Adapter pages on the docs site before changing the
product or any `registry-adapter*` crate.

- The Adapter pages on the docs site state the product contract: the artifact
  model, the engine (a bounded Rust port of Apache Camel), writes and failure
  semantics, authorization, audit, and configuration formats. The pages are
  `docs/site/src/content/docs/configure/adapter.mdx`, `adapter-routes.mdx` and
  `adapter-jobs.mdx`. The code and its tests decide where a page and the code
  disagree; fix the page.

## Area ownership

| Area | Owns |
|---|---|
| `crates/registry-adapter-transform` | Checked mapping model, code tables, bounded joins, field projection and validation of in-memory data |
| `crates/registry-transform` | Experimental offline CLI for local files, built from source |
| `crates/registry-adapter-core` | Source-neutral Adapter model, wire DTOs, `adapter.*` problem codes, and pure authoring checks; no I/O (it depends on `registry-platform-httputil` only for its pure header predicates and bounds, and on `registry-platform-audit` only for the shared `audit` destination types) |
| `crates/registry-adapter-engine` | Bounded route engine, components, compilation and replay shared by facade, jobs and Evidence; no listener or PostgreSQL client |
| `crates/registry-adapter` | Governed facade, caller security, audit journal and idempotency custody over the shared engine; optional typed payment host and PostgreSQL attempts |
| `crates/registry-payment-protocol` | Runtime-free typed collection, disbursement, observation, reporting and problem contract |
| `crates/registry-payment-simulator-connector` | Standalone synthetic P2G wire and transport; no product clients, stores or runtimes |
| `crates/registry-payment-mifos-connector` | Released Mifos Payment Hub EE wire and signature profile; the payment host owns key custody |
| `crates/registry-adapterctl` | Adapter authoring and operator tooling and the `adapterctl` binary |
| `crates/registry-adapter-job` | The ingestion-job host and the `adapter-job` binary: the item table, the pass, interval and authenticated hook triggers, and the destination seam; it keeps identity and position only, never payloads |
| `crates/registry-adapter-connectors` | BReg connector over `registry-breg-client`, behind the job host's off-by-default `direct-breg` feature. Engine and facade cannot reach it; the dependency gate names the exact permitted path |
| `products/adapter/` | `README.md`, schemas, profiles, packs, examples, fixtures (including the source-shape fixtures and the bad-authoring corpus), and product scripts |

The platform reuse is fixed: the runtime reaches
`registry-platform-script`, `-oidc`, `-httputil`, `-ratelimit`,
`-audit` (the host's audit journal writer and the `CallContextAudit` type,
and in core only the shared `audit` configuration types),
`-config`, `-yaml`, `-authcommon`, `-crypto`, `-canonical-json`, `-metrics`
(the operator-private metrics listeners), `-buildinfo`, `-httpsec`,
`-resilience`, `-hooks`, and `-sqlite`, and never another
product's runtime, tooling, or protocol types. Product logic (routes, EIP
processors, mapping, disclosure) never moves into a platform crate. The
generic primitives under `throttle`, `circuitBreaker`, and redelivery live in
`registry-platform-ratelimit` and `registry-platform-resilience`; the
processors and the redelivery loop stay in the Adapter engine. The engine is
shared by facade, jobs and Evidence through named execution profiles.
The transformation library has no host or file dependencies. The offline
CLI owns local files and can read an Adapter pack through core.
Evidence
links only Adapter core and engine; its authorization, assertion meaning,
signing and access/disclosure audit remain Evidence-owned. Shared platform
changes preserve each consuming product's policy and have consumer proof.
`[ingestion]` The ingestion exception to "never another product's protocol
types" is the connector crate above: it reaches `registry-breg-client`
only, behind a feature, never a product runtime, CLI, or database crate, and
`products/adapter/scripts/check_dependency_direction.py` enforces that
boundary mechanically. No facade binary and
neither engine crate links the ingestion connector crate.
The payment-host exception is `registry-adapter::payments`. The host links
the payment protocol, standalone simulator and Mifos provider connectors, and
public `registry-breg-client` for authoritative bill and instruction reads and
restricted binding and reporting Actions. Its authoring tool may inherit that
host closure and link the provider connectors for offline fixture replay. Core
and engine remain source-neutral and have no payment types, stores or product
clients. No product runtime, tooling, database crate or Coordinator client
enters the payment host closure.

## Gates

Run from the worktree root; every cargo invocation carries
`CARGO_TARGET_DIR=<target-dir> PATH="$HOME/.cargo/bin:$PATH"`, your own
target directory for `<target-dir>`.

```bash
products/adapter/scripts/check-contracts.sh
products/adapter/scripts/test-postgres.sh
```

`check-contracts.sh` runs the dependency-direction gate first (the
`test_dependency_direction.py` unittest, then
`check_dependency_direction.py`), and the CI Adapter job runs it through
this script. It then runs the verification floor: `cargo fmt --check`
over the workspace plus clippy and tests over the facade, core, shared
engine, transformation library, offline CLI, job host, connectors and authoring crates, including the explicit
source, destination and hook features,
the `adapterctl verify --live` synthetic TLS proof under the `tls-test`
feature, the generated schemas held to their generator, the platform
configuration-format lint, `check-port-table.py`, the example checks and
fixture replays, the source-shape contracts and fixture replays, and the
bad-authoring corpus. `test-postgres.sh` runs the adapter crates'
`postgres-test` suites: without `ADAPTER_TEST_DATABASE_URL` it starts and
removes its own loopback PostgreSQL 17 container; with the variable set it
uses that server as given.
The `provision_postgres` target of `registry-adapterctl` (feature `postgres-test`)
needs `PROVISION_TEST_DATABASE_URL`, a disposable superuser URL
(`sslmode=verify-full` on a server that offers verified TLS), and
`PROVISION_TEST_DATABASE_CA`, the path of the CA PEM. It fails without them.
The `job_provision_postgres` target uses the same fixture and also requires
`ADAPTER_JOB_BIN`, the path to `adapter-job` built from the same checkout.
Run that target explicitly with `--features postgres-test`.

## Verify commands

```bash
CARGO_TARGET_DIR=<target-dir> PATH="$HOME/.cargo/bin:$PATH" cargo fmt --check
CARGO_TARGET_DIR=<target-dir> PATH="$HOME/.cargo/bin:$PATH" cargo clippy -p registry-adapter -p registry-adapter-core -p registry-adapterctl --all-targets -- -D warnings
CARGO_TARGET_DIR=<target-dir> PATH="$HOME/.cargo/bin:$PATH" cargo test -p registry-adapter -p registry-adapter-core -p registry-adapterctl --locked
```

Every adapter diagnostic is value-free under an `adapter.*` code
(CFG-SEC-3): a report names the artifact, the
JSON Pointer, and the code, never a value that could carry secret or
environment material. Configuration formats follow
`products/platform/CONFIG-CONVENTIONS.md`; the `Adapter` envelope prefix
and the v1alpha1 format kinds are registered in
`products/platform/config-formats.yaml`.

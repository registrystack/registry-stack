# Platform guidance

This guide covers `registry-platform-*` crates, `registry-session` and `products/platform`.
Platform owns shared primitives. Each consuming product owns its complete
authorization, configuration, disclosure, durable state, and audit-release
contract. Reuse a primitive when its semantics fit; do not move product policy
into the platform just to remove superficially similar code.

Platform owns the session service's runtime file, PostgreSQL session store,
browser sign-in and sign-out, private per-call gateway check and Envoy
fragments. Among workspace crates and every other `registry-*` package,
`registry-session` reaches only `registry-platform-*` crates. Only
`registry-cli-docs` may reach Session, to read its command tree. The
[`check-session-dependencies.py`](scripts/check-session-dependencies.py) gate
enforces both directions over normal and build dependencies and each package's
own dev-dependencies, so a test cannot link what the package may not, and
names the path of every reach it refuses. Session issues no tokens and owns no
product authorisation. Public pages (`public: true`) and public functions
(`callers.public: {}`) never inherit browser cookies or caller authority: a
public function reaches only declared BReg and Scheduling modules through a
dedicated `asService` role reserved for public functions, emits no external
`Registry-Call-Id` or Envoy access-log line, and writes value-free UTC-minute
aggregate outcome counts under `registry-session-public-audit/v1` (instead of
per-call records) while failing closed when the audit journal is unavailable.
Keep its check listener private to
the gateway and run one replica. `SESSION_FIRST_RELEASE` in
`release/scripts/release_roster.py` adds its binary to numbered releases from
v0.51.0.
`SESSION_IMAGE_FIRST_RELEASE` adds its container image from v0.52.0.

Platform also owns [the configuration conventions](CONFIG-CONVENTIONS.md),
the rules every product's configuration formats follow, and the shared reader
and gates that enforce them. A change to a rule changes its gate in the same
change.

Read the changed crate's README and public API, then identify actual consumers
through Cargo dependencies. Current versions, dependency ownership, and feature
gates come from the monorepo Cargo manifests and CI, not older standalone
release examples.

Preserve these shared boundaries:

- Configuration parsing and environment expansion report errors without
  exposing values. Products still validate their own complete closed model.
- Crypto and canonical JSON have single owners. Preserve exact algorithm,
  key-shape, identifier, and canonical-byte rules; do not add a second hashing
  or signing interpretation in a consumer. Protocol-bound payloads are
  byte-stable: sort sets before hashing or signing, use JCS where JSON byte
  equality matters, and let issuers generate identifiers such as
  `credential_id`, `jti`, and `sub_ref` when they take part in verification.
- Outbound HTTP validates targets and resolved addresses, bounds reads and
  work, and applies the chosen redirect/proxy policy. Structured URL building
  prevents data from changing path or query authority. Explicit deployment
  policies determine the allowed network boundary.
- Secret-bearing types redact diagnostics and keep key custody and zeroization
  guarantees. Use the shared `KeyReadiness` and `KeyStatus` gate for signer and secret
  integrations, and `AuditKeyHasher::audit_reference_hash` for identifier
  correlation. Tests assert redaction for key structs: an accidental
  `#[derive(Debug)]` is easy to miss in review.
- Security logs use stable, low-cardinality field names (`request_id`,
  `principal_id_hash`, `auth_mode`, `issuer`, `client_id`, `azp`, `scope`,
  `policy`, `decision`, `audit_envelope_id`, `error_code`, `failed_check`,
  `suppressed`, `trace_id`) and never include
  bearer tokens, raw API keys, private key material, full SD-JWTs, or
  unredacted subject identifiers.
- Audit primitives provide minimized, fail-closed records with keyed
  references; products decide which operations require durable acceptance
  before source access or release. The local file carries no hash chain, so
  only shipping it to append-only storage proves completeness.
- SQLite is bounded and read-only. Shared OIDC helpers verify tokens but do
  not replace each product's principal, claim, scope, or authority rules.

## Audit writer

Review `registry-platform-audit`'s file writer against this contract:

- It creates a missing audit directory owner-only, except below a
  world-writable, non-sticky ancestor, where it refuses and says to create the
  directory owned by the service user, mode 0700. Every refusal names its fix.
- Sealed segments are `<path>.<sequence>`. `<path>.seq` records the next
  sequence at open and before each rotation, so numbering continues across
  restarts even after a shipper removed every sealed segment.
- A shipper may copy and remove sealed segments while the writer runs.
  Retention deletes the oldest expired ones and never the active file, a lock,
  or another stream's active file; a failed deletion is logged, not fatal.
- An entry is acknowledged only after the file is synced, and every open syncs
  the directory before its first acknowledgement.
- A torn final line is moved at open to the owner-only side file
  `<path>.torn`, synced before the active file is truncated to its last
  complete line; an existing side file holding other bytes is never
  overwritten. The log names the side file and byte count, never the bytes.
- A configured path ending in a companion suffix (`.lock`, `.seq`, `.seq.tmp`,
  `.torn`, `.<8 digits>`) is refused; `AuditSegments` is the one reading of
  that namespace for writer and inspection tooling alike.
- A delivery terminal whose commit cannot be read back is answered
  `WorkerInterrupted` with the `Unknown` disposition, never a guessed state.
- Authorization audit records the outcome `denied` (reason
  `authorization.refused`), where product audit uses `refused`. The platform
  primitive audits an authorization decision, which is allowed or denied, not
  a refused request; the two words are not merged.
- A review fix adds no configuration key or companion file unless the defect
  cannot be fixed without one.

Keep APIs small enough for products and adopters to compose directly, with
safe defaults and explicit exceptional policies. Test a changed primitive
through a realistic consumer so an invariant does not accidentally require
duplicated configuration, a new daemon, or a product-specific adapter.

Run focused `cargo test --locked -p <changed-crate>` and relevant consumer
tests that can expose a changed assumption. Add a negative test when changing
a trust boundary. Shared feature or dependency changes also require applicable
all-feature checks selected by `.github/workflows/ci.yml` and
`.github/scripts/ci_changes.py`; a selected PR matrix is not a claim that every
workspace package ran.

Use `cargo deny check` for dependency or advisory policy
changes. Run `products/platform/scripts/check-config-conformance.py
--check-generated` after changing a shared runtime configuration block or a
runtime that reads `runtime.yaml` through `RuntimeConfigLoader`. Coverage and fuzz definitions live in CI and
[fuzz/README.md](fuzz/README.md). Run the affected gate locally when changing it
or when CI cannot supply the required proof; routine edits do not require a
new full-workspace assurance exercise.

## Generated outputs

Reproduce generated contracts with their owning generator.

| Path | Generator |
| --- | --- |
| `products/platform/generated/session-runtime/` | `cargo run --locked -p registry-session --features schema --example session-runtime-schema -- --output products/platform/generated/session-runtime` |

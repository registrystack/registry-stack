# Registry Platform

> **Experimental:** This codebase is under active development. Its APIs are evolving quickly and may be unstable.

Release label: pre-1.0 technical release for evaluation and integration pilots.

Shared Rust security and operational primitives for Evidence and related
registry services.

The crates live in the Registry Stack workspace under `crates/`, and the other
products consume them as workspace dependencies. They centralize
the pieces that should behave identically across services: outbound HTTP policy,
authentication helpers, OIDC verification, audit writing, browser-facing HTTP
security, SD-JWT VC support, crypto primitives, bounded SQLite reads, and
integration-test fixtures.

Platform also owns the [session service](../../crates/registry-session/README.md),
`registry-session`. It holds a person's tokens on the server and answers an
Envoy gateway's per-call check. It uses only platform workspace dependencies,
and no product crate depends on it. Run one replica with a dedicated
PostgreSQL database to keep sessions and pending sign-ins across restarts.
The check listener is private to the gateway. Numbered releases ship its
binary from v0.51.0 and its image from v0.52.0, as `SESSION_FIRST_RELEASE` and
`SESSION_IMAGE_FIRST_RELEASE` set.

## Crates

| Crate | Purpose |
| --- | --- |
| [`registry-session`](../../crates/registry-session/README.md) | Browser session service with server-held person tokens, a private gateway check and generated Envoy fragments. |
| [`registry-platform-activation`](../../crates/registry-platform-activation/README.md) | Shared PostgreSQL activation ledger, database identity binding, startup package checks, and runtime-role boundary enforcement. |
| [`registry-platform-audit`](../../crates/registry-platform-audit/README.md) | Shared JSON Lines audit writer, durable file acceptance, rotation, and keyed reference helpers. |
| [`registry-platform-authcommon`](../../crates/registry-platform-authcommon/README.md) | Provider-independent authentication helpers for Bearer tokens and API-key fingerprints. |
| [`registry-platform-buildinfo`](../../crates/registry-platform-buildinfo/README.md) | Shared build and version metadata. |
| [`registry-platform-canonical-json`](../../crates/registry-platform-canonical-json/README.md) | Canonical JSON serialization for digests and signatures. |
| [`registry-platform-config`](../../crates/registry-platform-config/README.md) | Environment expansion and shared configuration parsing helpers. |
| [`registry-platform-crypto`](../../crates/registry-platform-crypto/README.md) | Ed25519 JWK parsing, provider-backed signing, verification, DID validation, and JSON canonicalization. |
| [`registry-platform-dispatch`](../../crates/registry-platform-dispatch/README.md) | At-least-once dispatch core: fenced PostgreSQL job leases, retry and expiry policy, and operator replay over a product-owned job table. |
| [`registry-platform-hooks`](../../crates/registry-platform-hooks/README.md) | Shared hook contract: declarations, envelope, handler messages, compile-time rules, and the delivery core behind the `postgres` feature. |
| [`registry-platform-httpsec`](../../crates/registry-platform-httpsec/README.md) | Axum/Tower HTTP security middleware, CORS policy validation, body limits, and RFC 9457 Problem Details responses. |
| [`registry-platform-httputil`](../../crates/registry-platform-httputil/README.md) | Outbound HTTP clients, bounded response reads, URL construction, and SSRF-resistant fetch validation. |
| [`registry-platform-loopback`](../../crates/registry-platform-loopback/README.md) | The one definition of loopback for outbound destinations and loopback origins; `std` only. |
| [`registry-platform-metrics`](../../crates/registry-platform-metrics/README.md) | Prometheus text exposition (format 0.0.4) writer and counter and histogram state with bounded, value-free label sets. |
| [`registry-platform-objectstore`](../../crates/registry-platform-objectstore/README.md) | S3-compatible object storage and HTTP content verification transports, bound to a caller-supplied namespace, with fixed refusals and no retries. |
| [`registry-platform-oidc`](../../crates/registry-platform-oidc/README.md) | OIDC discovery, JWKS caching, and JWT verifier configuration shared by registry services. |
| [`registry-platform-postgres`](../../crates/registry-platform-postgres/README.md) | The `tokio-postgres` configuration that dials only the database addresses the shared transport check accepted. |
| [`registry-platform-posture`](../../crates/registry-platform-posture/README.md) | The declared posture (development or production), the `REGISTRY_STACK_POSTURE` variable and `--posture` flag rules, and the refusals before any file is read; `std` only. |
| [`registry-platform-predicate`](../../crates/registry-platform-predicate/README.md) | Product-neutral predicate language: syntax tree, strict YAML reader, `$filter` parser, site-profile type checker, Rust evaluator, and `explain` wording. |
| [`registry-platform-ratelimit`](../../crates/registry-platform-ratelimit/README.md) | Bounded in-memory keyed rate limiting: a token bucket and a fixed window counter over opaque caller keys. |
| [`registry-platform-resilience`](../../crates/registry-platform-resilience/README.md) | Bounded in-process resilience: the retry delay computation and a process-local circuit breaker state machine. |
| [`registry-platform-sdjwt`](../../crates/registry-platform-sdjwt/README.md) | SD-JWT VC issuance, RFC 9901 presentation handling, and key-binding validation helpers. |
| [`registry-platform-sqlite`](../../crates/registry-platform-sqlite/README.md) | Bounded read-only SQLite execution for Evidence source adapters. |
| [`registry-platform-testing`](../../crates/registry-platform-testing/README.md) | Mock IdP, mock HTTP upstreams, key fixtures, and cross-crate assertions for consumers. |
| [`registry-platform-text`](../../crates/registry-platform-text/README.md) | Deterministic Unicode text normalisation steps that products compose into their own named profiles. |
| [`registry-platform-x509`](../../crates/registry-platform-x509/README.md) | X.509 chain validation for JOSE `x5c` headers against configured trust anchors, outside TLS. |
| [`registry-platform-yaml`](../../crates/registry-platform-yaml/README.md) | The shared configuration reader: one YAML subset, typed decoding, and value-free diagnostics with a code, a position, and the fix. |

## Consuming the Workspace

Products in this workspace depend on a platform crate through the root
`[workspace.dependencies]` table and enable only the crates they need.

```toml
[dependencies]
registry-platform-httputil.workspace = true
registry-platform-oidc.workspace = true
```

The `registry-platform-httputil` crate uses `rustls` for outbound HTTPS.

## Development

### Toolchain pins

- Rust: pinned in the root [`rust-toolchain.toml`](../../rust-toolchain.toml) (currently `1.95.0`).
- `cargo-deny`: install `0.19.8` to match CI; older versions (≤ `0.14.x`)
  cannot parse the `[graph]` syntax used in the root [`deny.toml`](../../deny.toml).

```sh
cargo install --locked cargo-deny@0.19.8
```

### Common commands

Run checks from the workspace root:

```sh
cargo fmt --check
cargo build --locked -p 'registry-platform-*' --all-targets --all-features
cargo clippy --locked -p 'registry-platform-*' --all-targets --all-features -- -D warnings
cargo test --locked -p 'registry-platform-*' --all-targets --all-features
cargo llvm-cov --locked -p 'registry-platform-*' --all-features --fail-under-lines 80
cargo deny check
products/platform/scripts/check-config-conformance.py --check-generated
gitleaks dir --config .gitleaks.toml --no-banner --redact --timeout 120 .
```

CI pins `cargo-llvm-cov` 0.8.7, Gitleaks 8.30.1, and `cargo-fuzz`
0.13.2. Pull requests that change platform crates or their shared dependency
graph run the all-feature, coverage, and one-minute-per-target fuzz gates.

For focused work on one crate:

```sh
cargo test -p registry-platform-oidc
```

## Repository Files

Generated session contracts are owned by Platform:

| Path | Generator |
| --- | --- |
| [`generated/session-runtime/`](generated/session-runtime/session-runtime.schema.json) | `cargo run --locked -p registry-session --features schema --example session-runtime-schema -- --output products/platform/generated/session-runtime` |

- [`CHANGELOG.md`](CHANGELOG.md) records release-level changes.
- The root [`deny.toml`](../../deny.toml) defines dependency, license,
  advisory, and source policy for the monorepo dependency graph.

## License

Apache-2.0. See [`LICENSE`](../../LICENSE).

## Shared HTTP contracts

- [Error and status code reference](https://docs.registrystack.org/reference/errors/)
- [Request an access token from your own code](https://docs.registrystack.org/configure/request-an-access-token/)
- [Signed hook deliveries](https://docs.registrystack.org/reference/delivery-signing/)

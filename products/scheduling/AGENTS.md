# Registry Scheduling product

This directory owns the Scheduling product contract, generated API
description, checkpoint examples, and product-local verification scripts.
Read the workspace `AGENTS.md`, this file, and `README.md` before changing the
product.

- Treat `generated/registry-scheduling.openapi.json` as generated output.
  Change `scripts/generate_openapi.py`, then run it and its `--check` mode.
- Treat `generated/runtime/runtime.schema.json` the same way: it is derived
  from the strict `RuntimeConfig` types. Regenerate it, then run the drift
  test:

  ```sh
  cargo run --locked -p registry-scheduling --features schema \
    --example runtime-schema -- --output products/scheduling/generated/runtime
  cargo test --locked -p registry-scheduling --features schema \
    schema::tests::committed_runtime_schema_matches_generated_bytes
  ```

- Keep `contracts/security-invariant-matrix.yaml` and
  `contracts/security-test-traceability.yaml` scoped to implemented Scheduling
  behavior. A mapped test is not evidence that the test ran.
- Record a deliberate behaviour a reader could mistake for an oversight in
  `contracts/recorded-decisions.yaml`, with the tests that hold it. An entry
  records the behaviour; the reasoning belongs in the pull request description.
- Changes to authentication, authorization, audit, data minimization, or
  retention are security-sensitive: update the security model page
  (`docs/site/src/content/docs/security/scheduling.mdx`) in the same change when a trust boundary, operator obligation, or accepted residual
  changes, and put the review narrative in the pull request description.
- Preserve the source-neutral boundary: no scheduling crate, directly or
  through any shared dependency, reaches a Base Registry Engine, Casework,
  Document Store, Evidence, or Messaging crate, and none of those products
  reach a scheduling crate. Run `scripts/check_dependency_direction.py` after
  dependency changes.
- The three starter directories under `examples/` are the checked snapshots
  for `schedulingctl init` on 2026-10-01. The `resource-reservations` example
  also keeps a README the template does not write. The CLI test checks the
  exact snapshot bytes and the checkpoint verifies both fresh and committed
  projects. When `init` changes a file, keep each applicable snapshot in
  sync and date its fixture cases relative to the fixture clock.
- Keep authored examples and the checkpoint demo small. Do not add a
  later-wave surface to close a documentation obligation; record the exclusion
  instead.
- PostgreSQL verification requires a separate disposable database and the
  `postgres-test` feature. A test binary that skips because its database URL
  is absent is not database verification.
  In `postgres_commitments`, `store` is the runtime login with only the grants
  an activation issues, and `owner` is the migration login: use `owner` only
  for what `schedulingctl` does.
  The `provision_postgres` target of `registry-schedulingctl` needs
  `PROVISION_TEST_DATABASE_URL`, a disposable superuser URL (`sslmode=verify-full`
  on a server that offers verified TLS), and
  `PROVISION_TEST_DATABASE_CA`, the path of the CA PEM. It fails without them.

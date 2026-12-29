# Registry Notifications product

This directory owns the Notifications product contract, generated API description,
examples, and product-local verification scripts. Read the workspace
`AGENTS.md`, this file, and `README.md` before changing the product.

- Treat `generated/registry-notifications.openapi.json` and
  `generated/runtime/runtime.schema.json` as generated output. Both come from
  `crates/registry-notifications/src/schema.rs`; the regeneration commands are in
  `README.md`, and the checkpoint fails when either drifts.
- Keep `contracts/security-invariant-matrix.yaml` listing all twelve
  invariants: the ten of the product specification, NOTIFICATIONS-SEC-11 and
  NOTIFICATIONS-SEC-12. A
  pending row names the slice that owes it and cites no test; it becomes
  partial or enforced only in the change that adds the negative test that
  earns it. A mapped test is not evidence that the test ran.
- Record a deliberate behaviour a reader could mistake for an oversight in
  `contracts/recorded-decisions.yaml`, with the tests that hold it. An entry
  records the behaviour; the reasoning belongs in the pull request description.
- Preserve the product boundary: no Notifications crate, directly or through any
  shared dependency, reaches a Base Registry Engine, Casework,
  Booking, or Evidence crate, and none of those products reach the Notifications
  runtime or `notificationsctl`. The core depends on no other Notifications crate and
  the client never reaches the runtime. Run
  `scripts/check_dependency_direction.py` after dependency changes.
- A credential is always a `secret:` reference in a member ending in `Ref`.
  Never accept an environment expression, an inline value, or a request field
  in its place.
- Changes to authentication, authorization, audit, data minimization, or
  retention are security-sensitive: update the matrix in the same change, and
  the security model page (`docs/site/src/content/docs/security/notifications.mdx`) when a trust boundary, operator obligation, or accepted
  residual changes. Put the review narrative in the pull request description.
- PostgreSQL verification requires a disposable database and the
  `postgres-test` feature. A test binary that skips because its database URL
  is absent is not database verification.
  The `provision_postgres` target of `registry-notificationsctl` needs
  `PROVISION_TEST_DATABASE_URL`, a disposable superuser URL (`sslmode=verify-full`
  on a server that offers verified TLS), and
  `PROVISION_TEST_DATABASE_CA`, the path of the CA PEM. It fails without them.

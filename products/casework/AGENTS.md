# Registry Casework product

This directory owns the Casework product contract, generated API description,
canonical examples, and product-local verification scripts. Read the workspace
`AGENTS.md`, this file, and `README.md` before changing the product.

- Treat `generated/registry-casework.openapi.json` as generated output. Change
  `scripts/generate_openapi.py`, then run it and its `--check` mode.
- Keep `contracts/security-invariant-matrix.yaml` and
  `contracts/security-test-traceability.yaml` scoped to implemented Casework
  behavior. A mapped test is not evidence that the test ran.
- Preserve the source-neutral boundary: the core and generic client do not
  depend on a source product, and BReg packages do not depend on Casework. Run
  `scripts/check_dependency_direction.py` after dependency changes.
  Rust adopter tests use the focused Casework client. Installed Node.js and
  Python journeys exercise the unified language packages as separate consumers.
- Use explicitly disposable PostgreSQL databases. Current review, activation,
  and assignment suites accept `CASEWORK_REVIEW_TEST_DATABASE_URL`,
  `CASEWORK_ACTIVATION_TEST_DATABASE_URL`, and
  `CASEWORK_ASSIGNMENT_TEST_DATABASE_URL`; fixtures isolate themselves in
  unique schemas. A fixture opens its schema with `SplitDatabase`, whose
  `runtime_store` is the runtime login with only the grants an apply issues;
  a test that needs the migration login asks for `migration_store`.
  The native BReg journey also uses `BREG_TEST_DATABASE_URL`.
  The separate `caseworkctl` split-role session test uses
  `CASEWORK_TEST_DATABASE_URL`. The `caseworkctl provision` test reads the
  shared `PROVISION_TEST_DATABASE_URL`, a disposable superuser URL on a server
  that offers verified TLS, and `PROVISION_TEST_DATABASE_CA`, the
  path of the CA bundle that verifies it.
  Never point test URLs at retained operator data.
- Keep the submitted and current-source examples small and executable. Preserve
  exact policy and provider bindings, reviewer disclosure, independent producer
  apply authority, and meaningful review and staffing proof when editing them.
- Changes to authentication, authorization, audit, data minimization,
  retention, or erasure are security-sensitive and need the security model page
  (`docs/site/src/content/docs/security/casework.mdx`) updated in the same change when a trust boundary, operator obligation, or
  accepted residual changes, with the review narrative in the pull request
  description.

These two packages are the unedited output of the released v0.61.0
`evidencectl package --posture development`. No shipped package declares
credential status or holder-presented acquisition, so these two cover both.
`crates/registry-evidence/tests/configuration_revisions.rs` holds every later
build to the package digest and the `configurationRevision` values that
`evidence bundle-check --bundle <package> --json --posture development` of
v0.61.0 reported for them. Do not edit or repackage them.

- `holder-presented` is `products/evidence/examples/wallet-presentation`,
  unchanged, with its `wallet-target.yaml`.
- `credential-status` is `products/evidence/examples/operator-active` with its
  `local-target.yaml` and these changes:
  - The definition and its grant offer `sd-jwt-vc` instead of `signed-jws`.
  - The target's `providerId` is `https://evidence.example.org`, and the target
    has a `credentialStatus` block with one hook source,
    `https://registry.example.org`.
  - The definition declares the `credentialStatus.sourceChanges` that the
    package's `evidence.yaml` shows. It leaves `maximumChangePercent` out, so
    the revision also covers a member that takes its default.

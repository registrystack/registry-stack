# Historical External Inputs

RegistryStack-owned product code lives in this monorepo. Crosswalk was a pinned
external source input for retired Relay V1 and Notary release shapes:

```yaml
crosswalk:
  repo: PublicSchema/crosswalk
  ref: 1d44ec735fdc8a7c719264b339574371e8330337
  status: retired historical input
```

Current `main` has no Crosswalk Cargo dependency or executable release check.
Historical release manifests retain the reviewed pin without modification.
Verify a pre-v0.19 release from its exact source tag and archived assets.

## Crosswalk Pin Rationale

Crosswalk provided CEL helpers, function modules, and PublicSchema mapping used
by the retired Notary source-adapter stack and Relay V1 policy and mapping
paths. It remained external because it was independently maintained upstream,
while those Registry Stack releases needed a repeatable, reviewed source input.

The pin remains recorded in historical `release/manifests/registry-stack-*.yaml`
files. It is absent from the current workspace manifest and lockfile.

The pin prevents unreviewed drift in PublicSchema mapping behavior, CEL helper
semantics, and Crosswalk's transitive dependency graph.

Crosswalk can return only through an explicit product and dependency review.
Such a change would add a new current dependency; it must not rewrite the
historical manifests that record earlier release inputs.

## PublicSchema Snapshot

`crates/registry-linkml/publicschema/` vendors a snapshot of the
[PublicSchema](https://publicschema.org) reference model: repository
`https://github.com/PublicSchema/publicschema.org`, commit
`af10377ab57a416b07e93cc8277764895e974689` from 2026-12-03, version 0.3.0,
licensed Creative Commons Attribution 4.0 International. It is a current
vendored input, not a historical one. This commit, on upstream `main`,
includes the draft government and agricultural holder concepts used by the
maintained BReg starters. It also supplies class-specific sensitivity for the
subject links of service applications and administrative decisions.

`crates/registry-linkml/publicschema/sync-snapshot.sh` refreshes the vendored
files from a local checkout of the upstream repository and writes `PIN.yaml`
with the commit, date, and version it read.

`registry-linkml` reads the snapshot at build time, and `bregctl init --from
publicschema` depends on `registry-linkml` for it. The snapshot is data read
at build time, not a Cargo dependency: no crate depends on a PublicSchema
package, and the workspace lockfile carries no PublicSchema entry.

The pin has needed correction before: a previous pin sat on a PublicSchema
branch commit that was later squash-merged upstream, so it was no longer
reachable from upstream `main`. Confirm a new pin candidate is reachable from
upstream `main` before recording it in `PIN.yaml`.

### Review triggers

Review this snapshot when:

- the pin in `crates/registry-linkml/publicschema/PIN.yaml` is bumped to a new
  upstream commit;
- PublicSchema publishes a release after version 0.3.0;
- a starter beyond `household` is added to
  `crates/registry-linkml/publicschema/starters/`;
- any vendored file under `crates/registry-linkml/publicschema/schema/`
  changes.

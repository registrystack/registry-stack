# v0.62.0 successor of the frozen predecessor

`package/` is the successor of
[`../v0.62.0-action-predecessor/package`](../v0.62.0-action-predecessor/README.md),
sealed by the same released `bregctl` 0.62.0. It adds the optional field
`remark` to the record type and changes nothing else in the project.

It stands for a package that waits while the operator moves to this release.
`crates/registry-bregctl/tests/provision_postgres.rs` activates it with this
release over its predecessor. `crates/registry-breg/tests/postgres_migration.rs`
plans it with this release over a database that lost a grant.

## Make it again

Follow the steps of the predecessor with the two files of this package,
`package/source/registry.yaml` and `package/tests/journeys.yaml`. In step 6,
add `--baseline-package PREDECESSOR` to `test` and `package`, the absolute path
of the package directory of the predecessor. A second sealing in another new
database matched `package/` in every file.

The result has the digest
`sha256:d1989e237fcff9f6707b53ab50e8c6456abd62c248aacb0d07514eb38bc3e19d`.

Do not edit any file under `package/`: every byte is bound by `SHA256SUMS` and
the manifest.

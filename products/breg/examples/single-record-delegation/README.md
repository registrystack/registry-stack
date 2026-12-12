# Delegation of one Record instance

A membership source can key directly on the Record type being delegated, here `case`. A delegate then reaches only that one `case` instance for reads and for Actions that reference `case` without writing it.

- `case-delegation` keys on `case`, declares `validity: {from: valid-from, until: valid-until}`, and lists `profiles: [case-delegate]`.
- `case-delegate` reads `case` through `{field: id, membership: case-delegation}`.
- `add-case-note` references `case` (not written by the Action plan) under `{field: id, membership: case-delegation}` and creates a `case-note` under `{field: case, membership: case-delegation}`.

## Limits

- An `id` membership entry cannot bound any write to `case` itself. Direct `patch` or `tombstone` on `case`, and any Action or Proposal whose plan writes `case`, fail `bregctl check` with `breg.access.membership-key-type`.
- To let a delegate edit the case's own fields, model a separate linked record (like `case-note`) or key the delegation on a parent Record type that `case` references.
- A delegate's rights come from the delegate's own access profile (`case-delegate`) and membership row. BReg does not intersect those rights with what another party on the case could do.

## Check and test

From the repository root:

```sh
cargo run --locked -p registry-bregctl -- check products/breg/examples/single-record-delegation --production
cargo run --locked -p registry-bregctl -- check products/breg/examples/single-record-delegation --file products/breg/examples/single-record-delegation/tests/journeys.yaml
```

The real-PostgreSQL end-to-end test lives in `crates/registry-breg/tests/postgres_acting_for_examples.rs`.

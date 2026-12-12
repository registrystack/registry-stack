# Guardian acting for a child

A legal guardian acts for a child through a dated `guardianship` membership source keyed on `person`.

- `registrar` registers `person` and `guardianship` records.
- `guardian` reads the child's `person` record through `{field: id, membership: guardianship}`.
- `guardian` creates and updates `enrolment` records linked to the child through `{field: person, membership: guardianship}` and invokes `submit-enrolment`.
- `guardianship` declares `validity: {from: valid-from, until: valid-until}` so authority starts and ends on exact timestamps, and lists `profiles: [guardian]`.
- Requests that name `Registry-Acting-For: <child-record-id>` narrow every read, write, and Action to that child and record `changeContext.actingFor` in revision history.

## Limits

- A guardian cannot directly patch or tombstone the child's own `person` record. An `id` membership entry bounds reads and non-written Action targets only (`breg.access.membership-key-type`). Changes to the child's own `person` record need a separate authority such as a registrar grant or a reviewed Proposal.
- A guardian cannot create, extend, or reactivate a `guardianship` row (`breg.access.membership-source-write`).
- A guardianship row outside its `[valid-from, valid-until)` window admits nobody on the next request. Overlapping active windows for the same child and guardian are refused by the database exclusion constraint (`btree_gist`) with `409 membership.validity-overlap`.
- A delegate's rights come from the delegate's own access profile (`guardian`) and membership row. BReg does not intersect those rights with what the represented child could do.

## Check and test

From the repository root:

```sh
cargo run --locked -p registry-bregctl -- check products/breg/examples/guardian-for-child --production
cargo run --locked -p registry-bregctl -- check products/breg/examples/guardian-for-child --file products/breg/examples/guardian-for-child/tests/journeys.yaml
```

The real-PostgreSQL end-to-end test lives in `crates/registry-breg/tests/postgres_acting_for_examples.rs`.

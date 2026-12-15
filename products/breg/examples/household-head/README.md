# Household head acting for a household

A household head acts for a household through a dated `household-headship` membership source keyed on `household`.

- `registrar` registers `household` and `household-headship` records.
- `household-head` reads the household record through `{field: id, membership: household-headship}`.
- `household-head` creates, patches, and proposes `benefit-application` records linked to the household through `{field: household, membership: household-headship}`.
- `household-headship` declares `validity: {from: valid-from, until: valid-until}` and lists `profiles: [household-head]`.
- Requests that name `Registry-Acting-For: <household-record-id>` restrict every read, write, and Proposal to that single household and store `actingFor` on Proposal documents and revision history.

## Limits

- The headship source binds the head to the `household` record, not directly to each individual member's `person` record.
- A household head cannot patch or tombstone the `household` record itself through an `id` boundary (`breg.access.membership-key-type`). Changing household details needs a separate authority such as a registrar Action.
- A household head cannot change, extend, or transfer `household-headship` (`breg.access.membership-source-write`).
- A delegate's rights come from the delegate's own access profile (`household-head`) and membership row. BReg does not intersect those rights with what the represented household or its members could do.

## Check and test

From the repository root:

```sh
cargo run --locked -p registry-bregctl -- check products/breg/examples/household-head --production
cargo run --locked -p registry-bregctl -- check products/breg/examples/household-head --file products/breg/examples/household-head/tests/journeys.yaml
```

The real-PostgreSQL end-to-end test lives in `crates/registry-breg/tests/postgres_acting_for_examples.rs`.

The committed `openapi.json` is generated from `registry.yaml` with
`cargo run --locked -p registry-breg --example example-artifacts -- --output <directory> --project household-head`
(copy `generated/openapi.json`). It documents `GET /v1/acting-for/parties`
(`BRegActingForPartiesPageV1`, a display-only page carrying required top-level
`register` from the accepted issuer audience alongside `parties` and
`pageInfo`), `Registry-Acting-For` and its response echo on the Start and
Proposal routes, and `actingFor` on Proposal documents.

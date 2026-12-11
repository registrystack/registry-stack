# Read-only delegate and acting delegate of the same party

The profile decides the rights, the membership decides the party, and the membership source lists the profiles it admits. Using two sources keyed on the same party separates read-only observers from delegates who may write.

- `read-only-mandate` lists `profiles: [observer-delegate]`, which grants only `get` and `list`.
- `acting-mandate` lists `profiles: [acting-delegate]`, which grants `get`, `list`, `create`, `patch`, and `revisions`.
- Both sources declare `validity: {from: valid-from, until: valid-until}`.
- A person holding only a `read-only-mandate` cannot write under `acting-delegate` even when their token carries both scopes.

## Limits

- Do not put both `observer-delegate` and `acting-delegate` in the same source's `profiles` list if you want them separated per person. A single source admits every listed profile for every holder.
- Pointing `acting-delegate` at `read-only-mandate` fails `bregctl check` with `breg.access.membership-profile-not-listed`.
- Neither delegate can patch the `organization` record itself through an `id` boundary (`breg.access.membership-key-type`).
- A delegate's rights come from the delegate's own access profile (`observer-delegate` or `acting-delegate`) and membership row. BReg does not intersect those rights with what the represented organisation could do.

## Check and test

From the repository root:

```sh
cargo run --locked -p registry-bregctl -- check products/breg/examples/delegated-access --production
cargo run --locked -p registry-bregctl -- check products/breg/examples/delegated-access --file products/breg/examples/delegated-access/tests/journeys.yaml
```

The real-PostgreSQL end-to-end test lives in `crates/registry-breg/tests/postgres_acting_for_examples.rs`.

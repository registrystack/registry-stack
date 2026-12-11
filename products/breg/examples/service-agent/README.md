# Professional agent acting for one service only

A professional agent (such as an accountant) can act for many organisations in one service without reaching another service. Each kind of mandate is its own membership source that lists only the profile for that service.

- `tax-mandate` keys on `organization`, declares `validity: {from: valid-from, until: valid-until}`, and lists `profiles: [tax-agent]`.
- `licensing-mandate` keys on `organization`, declares `validity: {from: valid-from, until: valid-until}`, and lists `profiles: [licensing-agent]`.
- Even if an accountant's token carries both `registry:tax:act` and `registry:licensing:act`, holding a `tax-mandate` for an organisation never admits them under `licensing-agent`.
- Naming `Registry-Acting-For: <client-a-id>` restricts every request to that one client, even when the accountant holds tax mandates for many clients.

## Limits

- Each kind of mandate needs its own membership source. There is no wildcard mandate across services.
- A mandate source admits only the profiles in its `profiles` list. Pointing `licensing-agent` at `tax-mandate` fails `bregctl check` with `breg.access.membership-profile-not-listed`.
- An agent cannot patch the client's `organization` record itself through an `id` boundary (`breg.access.membership-key-type`), and cannot edit or extend their own mandate (`breg.access.membership-source-write`).
- A delegate's rights come from the delegate's own access profile (`tax-agent` or `licensing-agent`) and membership row. BReg does not intersect those rights with what the represented organisation could do.

## Check and test

From the repository root:

```sh
cargo run --locked -p registry-bregctl -- check products/breg/examples/service-agent --production
cargo run --locked -p registry-bregctl -- check products/breg/examples/service-agent --file products/breg/examples/service-agent/tests/journeys.yaml
```

The real-PostgreSQL end-to-end test lives in `crates/registry-breg/tests/postgres_acting_for_examples.rs`.

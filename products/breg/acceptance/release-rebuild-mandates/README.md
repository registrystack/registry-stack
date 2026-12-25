# Release rebuild mandates acceptance project

The upgrade rehearsal builds this project twice, as it does with
[`release-rebuild`](../release-rebuild/README.md). It holds what depends on a
membership, in a registry of organizations and their delegates:

- a mandate that counts between two moments, or until it is made inactive
- reads, writes, history and Actions that need a current mandate
- a caller with several mandates who names the organization a request is for
- a unique rule that counts only open filings, and one that also counts the
  filings that the registrar removed
- a guard with a reason that compares a date with today in the time zone UTC

The requests are in
[`rebuild-requests.yaml`](../../contracts/rebuild-requests.yaml). The project
must stay valid for the release the rehearsal starts from.

Check the configuration and journeys with the repository's `bregctl`:

```sh
cargo run --locked -p registry-bregctl -- check products/breg/acceptance/release-rebuild-mandates
```

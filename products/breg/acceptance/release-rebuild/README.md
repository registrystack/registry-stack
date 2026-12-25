# Release rebuild acceptance project

The upgrade rehearsal builds this project twice: with the published release
and with the source under test. It sends both the same requests and compares
what BReg answers, stores and sends. The project therefore uses, in one small
contact directory, the parts of BReg whose result a package decides:

- a random `code`, and a sequence `number` for each jurisdiction
- a unique email address and a lookup by number
- three access profiles that differ in scope, purpose, kind of caller, client,
  row boundary and readable fields
- `update-contact-email`, an immediate Action with a guard
- `register-contact`, a Proposal without review that a person applies
- `auto-register-contact`, a Proposal without review that BReg applies
- `correct-contact-name`, a Proposal that BReg applies after its review
- hooks for a created Record, a patched Record and a finished registration

The requests are in
[`rebuild-requests.yaml`](../../contracts/rebuild-requests.yaml). Give a new
part of this project one allowed and one refused request there. The project
must stay valid for the release the rehearsal starts from.

Check the configuration and journeys with the repository's `bregctl`:

```sh
cargo run --locked -p registry-bregctl -- check products/breg/acceptance/release-rebuild
```

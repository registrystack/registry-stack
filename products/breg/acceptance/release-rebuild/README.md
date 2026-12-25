# Release rebuild acceptance project

The upgrade rehearsal builds this project twice: with the published release
and with the source under test. It sends both the same requests and compares
what BReg answers, stores and sends. The project therefore uses, in one small
contact directory, the parts of BReg whose result a package decides:

- a random `code`, and a sequence `number` for each jurisdiction
- a unique email address and a lookup by number
- offices, which the module `directory-offices` adds. Their fields are public:
  a status from a vocabulary, a date, a number and a time. An editor may
  remove one
- a contact that may name the office where the contact works
- values with a limit: a length, a list of codes, a pattern and a range
- three access profiles that differ in scope, purpose, kind of caller, client,
  row boundary and readable fields
- `directory-dispatcher`, a profile that lists name corrections and never reads
  a contact, and `directory-trainee`, which may patch a contact but has no
  field that it may write. `bregctl check` warns about the second on purpose
- `directory-supervisor`, a profile that needs two scopes, two matching row
  values and a search, and takes either of two clients and two purposes
- `update-contact-email`, an immediate Action with a guard
- `register-contact`, a Proposal without review that a person applies. The
  reviewer may ask for its review context, which it does not have
- `auto-register-contact`, a Proposal without review that BReg applies
- `correct-contact-name`, a Proposal that BReg applies after its review
- `close-office`, an Action whose guard compares a status, an input and today's
  date in the time zone of the project, and `reopen-office`, which clears a
  field
- `open-office`, an Action that creates an office and its contact, both or none
- `record-inspection`, an Action whose plan is a script. For some findings the
  script makes a mistake on purpose, which BReg must refuse
- `plan-visit`, an Action whose guard needs a true value and a date that has
  not passed
- hooks for a created Record, a patched Record and a finished registration

The requests are in
[`rebuild-requests.yaml`](../../contracts/rebuild-requests.yaml). Give a new
part of this project one allowed and one refused request there. The project
must stay valid for the release the rehearsal starts from.

Check the configuration and journeys with the repository's `bregctl`:

```sh
cargo run --locked -p registry-bregctl -- check products/breg/acceptance/release-rebuild
```

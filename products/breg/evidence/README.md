# BReg and Evidence composition

These synthetic inputs connect independently governed products through public
CLIs and the existing HTTP lookup contract. BReg owns stored records, exact
selectors and source access. Evidence owns assertion meaning, caller grants,
minimum disclosure and signing. An export creates no authority in either product.
See [the export contract](https://docs.registrystack.org/configure/breg-evidence/) and [BReg development](https://docs.registrystack.org/configure/run-a-project-with-rstack-dev/).

| Input | Responsibility |
| --- | --- |
| `registry/` | Explicit native BReg project with two unique selectors, status facts, an operator and a lookup-only source profile. |
| `offline-starter/` | Complete native EvidenceProject with a pinned SQLite adapter pack, a derive Function, a local target, complete target authority and 13 SQLite fixtures. |
| `starter/` | Reviewed authoring fragment, derive Functions and 24 fixtures for two definitions sharing the imported BReg Source. |
| `public-check/` | Reviewed fragment, derive Function, output schema and 10 fixtures for a public check over a `--public-check` export. |
| `tests/verify-composition.py` | Offline maintainer proof using matching installed binaries. |

The default `bregctl init` creates a minimal contact directory with editor clients.
It supplies no Evidence lookup profile, source client or unique business key.
Use the explicit registry here for this integration; an existing institutional
registry must deliberately declare the unique selector and source authority it needs.

## Offline authoring and optional source import

Copy `registry/` into a new working directory as `./registry`. Start with the
complete offline project, which needs neither BReg nor a running service:

```sh
evidencectl init ./evidence --starter <this-directory>/offline-starter --profile local
evidencectl check ./evidence
evidencectl test ./evidence --target ./evidence/local-target.yaml --posture development
bregctl generate evidence-source ./registry \
  --access-profile evidence-source --record-type record \
  --selector by-code --selector by-registration-number \
  --fields status --source-id registry-status --connection registry \
  --output ./registry-status-export
evidencectl source import ./registry-status-export --project ./evidence
```

Import adds the normalized Source, lookups and pinned adapter-pack
closure to the project. It supplies no assertion, derive Function or caller
grant. The existing offline definition remains independently runnable.

Follow [the definition fragment instructions](starter/README.md) to add the two
BReg definitions, derive Functions and fixtures. Then generate a complete local
target and review its separate authority:

```sh
evidencectl target new ./configured-target --local --project ./evidence
```

Add a `registry` connection to `configured-target/target.yaml`, with the registry
origin and its operator-approved authentication references.
The offline proof uses synthetic loopback bindings and resolves no credentials.
Run the completed project:

```sh
evidencectl check ./evidence --target ./configured-target --posture development
evidencectl test ./evidence --target ./configured-target --posture development
evidencectl package ./evidence --target ./configured-target --posture development --output ./candidate
```

The candidate contains the immutable `bundle/` and a separate target handoff.
Packaging is offline and does not deploy it. Keep generated exports, credentials
and candidates outside this maintained input tree and out of version control.

## Connecting a registry

Generate the export with `bregctl generate evidence-source` and add it with
`evidencectl source import`, as above. The import does not authorize Evidence
callers or define an assertion. A source identity already present in a project
must be reviewed through `source diff` and `source update`, rather than attached
again under conflicting choices.

The explicit source profile permits registry-wide exact lookups, expressed as
`rowBoundaries: unrestricted`. It cannot list, create or patch records and cannot
read `label`. Exported identity fields bind exact returned records but never
become facts. Missing status or unresolved identity never signs `false`.

## Maintainer proof

Run `tests/verify-composition.py` with matching `--bregctl`, `--evidencectl` and
`--evidence` paths and PyYAML. `--work-dir <new-directory>` retains synthetic
outputs privately. The runner starts no services and proves:

- Native offline initialization, checking, all 37 fixtures and packaging.
- Repeatable export bytes and inventory digests, unreadable-field refusal and
  tampered-import refusal without authored changes.
- Exact selector and returned-identity binding, minimum disclosure, unavailable
  outcomes, SQLite statement bounds and stale extracts through fixtures.
- Two definitions sharing one imported Source, with unrelated provenance leaving
  revisions unchanged and a consumed change leaving the offline definition unchanged.
- Native source update and incompatible fact rename refusal before authored changes.
- Guided connection's matching-tool requirement and missing-session refusal.
- A public check over a `--public-check` export: type-only facts, another pack
  version, refused fact rules, its 10 fixtures, and Evidence's refusal of the
  same definition over the ordinary export.

To verify the development source binding, pass `--dev-source-binding` and
the five matching executables (`--breg`, `--bregctl`, `--evidence`,
`--evidencectl`, and `--rstack`). The proof checks the binding's refusals,
starts both products over disposable PostgreSQL, verifies a signed lookup
answer, and checks authored files and credential cleanup. Add `--renewal`
to verify a second answer after the first machine token expires. Pass
`--preview-client PATH` with the matching `@registrystack/client` tarball
to exercise a two-actor preview. The preview needs Node and npm.

For the served synthetic licence check, give the same runner matching released
v0.49.0 binaries for all five options, including `--breg` and `--rstack`. It
starts a disposable BReg and Evidence run with Docker, compares two native
exports to the pinned inventory in `public-check/bregctl-v0.49.0.SHA256SUMS`,
and calls the public route on loopback. The served run also uses the Dev plan
and BReg test journeys pinned for that release in `public-check/`. The run exercises a valid licence, a
missing request member, a wrong code, a record issued without a code, and an
absent record. Use `--work-dir` to retain the generated authoring artifacts.

The offline runner does not establish successful retained-session attachment,
HTTP authorization, live signing or service operation. Those need the separate
native local lifecycle journey. Value changes need no new export; changes to a
consumed contract need a new export, `source diff`, and reviewed provider and
Evidence candidates before activation.

# Offline authoring examples

Run from the repository root with Python 3.11 or newer. The Python commands use
only the standard library. Choose a trusted local server built from this checkout.
No model, API key, live service, script runner or editor plugin is needed.

```sh
. scripts/cargo-runtime-library-path.sh
registry_cargo_build "$PWD" --locked --offline -p registry-language-server
cargo test --locked --offline -p registry-language-server
corpus=crates/registry-language-server/tests/authoring_corpus
server=${CARGO_TARGET_DIR:-target}/debug/registry-language-server
python3 -B -m unittest discover -s "$corpus"
python3 -B "$corpus/consumer.py" "$server"
python3 -B "$corpus/exercise.py" "$server"
python3 -B "$corpus/owners.py" "$server"
```

On macOS the build helper identifies the directory of the linked AWS-LC FIPS
library. Keep the same shell for the Python commands. The consumer forwards
only that directory to the child process as its library search path.

## Can visitors search by holder name?

The local consumer asks this one question about the synthetic harbour. The host
chooses the executable, working directory and entry file. The consumer sends a
fixed set of read-only v1 queries with the reviewed source revision. It returns
only selected evidence, source ranges and proposed examples. A changed revision,
missing evidence or incompatible tool stops the answer.

The public Function reaches the licences register as Public searcher. Its
Public search profile lists active licences. The result can show the holder's
name, but only the licence number can filter a list. It must have at least
four characters. Q17, Q174 and Q1748 test that boundary in the declaration.
The handler is empty. No runtime outcome follows from these examples.
Adding another filter would need an access review and would leave the number
requirement in place. The consumer never edits a grant.

## Reproduce the same query

Use scope `local`, basis `saved`, version 0 and selection `service.yaml`.
All coordinates are zero-based UTF-16 line and character pairs with an exclusive
end. The source includes the leading BOM when present. CRLF ends one line.

```json
{"protocol":"registry-authoring/v1","scope":"local","operation":"definition","position":{"file":"licences/registry.yaml","line":51,"character":23,"version":0}}
```

In `harbour` the selected inventory consists of `service.yaml`,
`licences/registry.yaml` and the empty `functions/search-licences/index.ts`.
The unbound archive includes a field of the same name. It must stay outside
this service query. The manifest supports explicit platform checks.
The reviewed field identity, definition, three uses, completion edits and
access evidence for this inventory are in `cases.json`.

The sibling `../fixtures/authoring` example also binds `archive/registry.yaml`.
Its four sources have a different revision. Run the comparison separately.
For each selection collect the unmodified v1 JSON replies from another
authorized local consumer, keyed by operation. Request definition,
references, completion, hover, diagnostics, symbols, schema, impact and
access at the same cursor. Do not strip or rewrite revisions, coverage,
providers, identities, diagnostic codes, array order or source positions.

```sh
python3 -B "$corpus/consumer.py" "$server" --compare harbour-replies.json
python3 -B "$corpus/exercise.py" "$server" --compare-shared four-source-replies.json
python3 -B "$corpus/owners.py" "$server" --compare owner-definitions.json
```

The exercise command checks disk and supplied inputs, stale and denied
requests, and changes made only to temporary copies or in-memory sources.
The supplied-input command is for a trusted host. Keep it outside a model's
tools. Concatenate the strings in `mixed.json` without a separator and encode
as UTF-8. Query the saved and editing versions independently. The replacement
changes just one token. Check the original SHA-256 again after Undo.

The owner command checks the definition at each public case in `owners.py`.
The optional comparison takes the raw reply keyed by case name. Incomplete
coverage is visible. A missing destination fails the command. The Document Generation
case first confirms that a name-only asset on disk gives no destination.
It then supplies `document-generation.yaml` and `templates/note.typ` as saved sources
at version 0 and `schemas/note.json` as an asset. Use that snapshot for
comparison. The output identifies the input mode of every case. The renewal
case checks the native action declaration. The typed call site requires a
separate language client. Flow navigation by itself cannot establish which
inputs are eligible.

## Stdio controls and timings

```sh
python3 -B "$corpus/owners.py" "$server" --stdio
python3 -B "$corpus/measure.py" "$server" --starts 7 --warm 30
```

The first command checks five existing YAML destinations over stdio.
The second uses three temporary registers. It repeats the run with sixteen
1020 KiB comment-heavy modules near the 16 MiB indexing limit and checks
that all modules were indexed. It measures process start through the first
jump, repeated completion and definition, then one full-document change
and a new jump. It reports nearest-rank p95, sample counts, bytes sent for
the change and process high-water memory where Linux exposes it. Run on
an idle host. Record the binary digest and host limits with the results.
These measurements cover the stdio transport only.

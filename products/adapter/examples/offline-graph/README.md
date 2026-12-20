# Check a pupil export offline

Use this optional example after the host has validated mapped JSON against its
target schema and before it signs or delivers the export. Adapter has no
Python dependency. This example uses synthetic records and no credentials.

Every authorised pupil and school must appear exactly once. Each pupil must
refer to a school in this export. A school must be primary or secondary.
These checks cannot establish that a pupil attends the *right* listed school.

## Run the example

From this directory, prepare Python 3.11–3.14 and the locked dependencies with
`uv sync --locked` on a build machine. With the environment ready, run offline.

```sh
uv run --locked --offline python check.py mapped.json source.json
uv run --locked --offline python -W error -m unittest -v
```

Expect exit 0 and `{"ok": true, "findings": []}`. For a refusal, change
`schoolId` in a copy of `mapped.json` to `s2`. The command exits 1 with
`adapter.graph.constraint`. It never writes records or prints validator reports.

The host supplies `source.json` independently from the authorised source
snapshot. Never derive these ID lists from the mapped export. Each file is
UTF-8 JSON up to 64 KiB. Both lists must be nonempty. IDs use 1–64 ASCII
letters, digits, underscores or hyphens.

## Test the mapping and graph check together

This separate test needs a local `registry-transform` binary. From this
directory with the Python environment ready, build it and run the test in
the same shell. The build helper sets the runtime library path on macOS.

```sh
root="$(git rev-parse --show-toplevel)"
. "$root/scripts/cargo-runtime-library-path.sh"
registry_cargo_build "$root" --locked -p registry-transform
export REGISTRY_TRANSFORM_BIN="${CARGO_TARGET_DIR:-$root/target}/debug/registry-transform"
uv run --offline --locked python -W error -m unittest -v integration_transform
```

Expect two passing tests. The CLI maps `../transform/graph/input.json` and
checks the target schema. The test compares the JSON with `mapped.json` and
passes the original CLI bytes to the signing and delivery stand-ins. Two
temporary input variants also pass the schema. A reference to an absent school
returns `adapter.graph.constraint` and replacing one pupil ID while keeping
the count returns `adapter.graph.focus`. Both hold signing and delivery.
All three checks use the same independent `source.json`.

## What the profile checks

`check.py` pins the bytes of the local JSON-LD context, SHACL shapes including
the school code list, conversion code and dependency lock. The worker creates
separate pupil and school URNs, expands the reviewed terms with RDFLib 7.6.0
and compares pySHACL 0.40.2's actual focus nodes for each shape to the source
IDs. Matching counts alone cannot detect a substituted identity. The worker
blocks Python socket and URL requests. No context comes from a record.

The test host calls `check.verify(mapped_bytes, source_bytes)`. If the check
is required, only a positive verdict lets it sign and deliver those original
bytes. Keep them in memory to avoid reading a changed file. On a timeout,
crash, missing verdict or refusal, hold the export.

| Finding after `adapter.graph.` | What to check |
| --- | --- |
| `input` | Check file access, JSON syntax, duplicate keys and size. |
| `profile` | Restore reviewed profile bytes and the locked environment. |
| `expansion` | Check IDs and fields against the example. |
| `focus` | Compare both lists with the authorised snapshot for missing, extra, duplicate or substituted IDs. |
| `constraint` | Check school references and the school type list. |
| `timeout`, `validator` | Check the local environment and reproduce with the synthetic pair. The worker has five seconds. |

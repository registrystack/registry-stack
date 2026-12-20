# registry-transform

Check a reviewed Adapter mapping and transform a complete local JSON snapshot.
This experimental CLI runs offline from a source build. It needs no generated
script, running service, database, deployment configuration or credentials.

## Try the district example

From the repository root, run these commands with an unused output name.

```sh
example=products/adapter/examples/transform/district
cargo run --locked -p registry-transform -- check "$example/district.mapping.yaml"
cargo run --locked -p registry-transform -- run "$example/district.mapping.yaml" \
  --dataset "pupils=$example/pupils.json" \
  --dataset "enrollments=$example/enrollments.json" \
  --dataset "schools=$example/schools.json" \
  --output district.json
```

Compare the JSON value with [expected.json](../../products/adapter/examples/transform/district/expected.json).
The two northern pupils keep their enrolments in source order. The southern
pupil has an empty list even though a northern pupil has the same identifier.

Both commands print the compiled identity and experimental capabilities.
The identity describes the plan. Check the exit status to confirm publication.
The CLI flushes the report before publishing, so a broken pipe leaves no
output file. When two CLI processes target the same name, the losing writer
exits with an output error before reporting its plan.
`check` only reads the model, its schema and any supplied pack. Pass
`--pack pack.yaml` to both commands when assignments use code maps.
`--deny-warnings` treats a configuration warning as a refusal.

## Inputs and output

- Choose `--input snapshot.json` for one document. For this example the
  document must have exactly three array members named `pupils`,
  `enrollments` and `schools`. Alternatively, supply each array in its
  own file with `--dataset NAME=FILE`. Declare each name once.
- Command-line paths resolve from the current directory. Use local regular
  files. The model's `targetSchema` is a relative path inside the model
  directory. Links in that path are refused.
- Each YAML file is limited to 1 MiB and the schema to 256 KiB. Input files
  together may contain at most 1 MiB. Use JSON with unique object keys and
  numbers that round-trip exactly.
- Document, Consultation, Evidence and immediate ingestion mappings return
  the projected object. Proposal ingestion returns the start input and empty
  submit body together. Source requests require a host exchange.
- The CLI creates the result only after validation, with owner-only permissions
  on Unix. It never replaces a file. Anyone with access to the result may see
  personal data. The operator controls access, retention and further release.
- Use a directory you control. The CLI reserves the output name with a private
  `.registry-transform-*.tmp` file. An interrupted process can leave that file
  behind. Treat it as sensitive, check whether a writer is still running and
  use a new output name to retry. Never consume the temporary file.
  Near the filename length limit, names differing only in case can share a
  reservation. Give concurrent runs distinct names.

## If a command fails

Diagnostics go to standard error. The suffix after `adapter.transform.`
identifies the next step.

| Suffix | What to check |
| --- | --- |
| `usage` | Run `registry-transform run --help` and choose one input mode. |
| `config` | Check the model, target schema and any referenced pack. |
| `input` | Check the file types, JSON and dataset names. |
| `mapping` | Check the reported category and compiled target against the snapshot. |
| `budget` | Reduce the size or work of the complete snapshot. Keep related rows together. |
| `report` | Check that standard output is writable and the receiving process is still reading. |
| `output` | Choose a new file in a writable directory. |

Success exits 0. A refusal exits 1, incorrect usage exits 2, and unavailable
files, report failures, publication failures or internal errors exit 3.

# Check a pupil record offline

This synthetic Consultation project exposes two identifiers and a mapped role.
The source sends the identifiers in one array. The mapping selects each by
type, keeps the leading zeros in `0007` and omits the source comment.
The pack maps `student` to `P`. The spelling `Student` has no entry.

Use `adapterctl` built from this checkout. From the checkout root, preview
both samples against `preview/expected.yaml`. The JSON report includes the
accepted values, so use only synthetic inputs.

```sh
example=products/adapter/examples/pupil-consultation
adapterctl mapping preview --format json "$example/pupil.mapping.yaml" --pack "$example/pack.yaml" \
  --input "$example/preview/good.json" --input "$example/preview/bad-role.json"
```

Expect `localId` to be `L-02`, `number` to be `0007` and `role` to be `P`.
The second sample must fail with `mapping.unmapped` at `role`.
To see what an exact
check catches, change the selector for `number` to `personLIN` in a copy.
Both identifiers are strings and fit the schema, but the preview reports a
difference at `number`.

Replay the Retrieve operation with the checked project and synthetic source.

```sh
adapterctl check "$example" --deny-warnings
adapterctl fixtures replay "$example"
```

The three entries check a complete public response for `U1`, a refusal for
the unknown role, and a refusal when the source sends `U2` for `U1`.
Replay uses the local transcript and requires no running source.

After editing the mapping, regenerate the script and refresh the project
pins before checking and replaying again.

```sh
adapterctl mapping generate "$example/pupil.mapping.yaml" --pack "$example/pack.yaml"
adapterctl project lock "$example"
```

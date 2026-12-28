# Compare two directory entries

A counter clerk needs to know whether a counter covers a branch district.
The machine request supplies two source-specific Record IDs. The branch
directory discloses only `district` to its reader and the counter directory
discloses only `servingArea` to a separate reader. Both BReg projects limit
rows to the caller's jurisdiction. Neither reader can create or change a
Record. A local decision table compares the two codes. The result reader
gets only `match`, `to-north` or `to-south` as routing advice.

## Reproduce the exports

From the repository root, set `BIN` to an absolute directory containing
`bregctl`, `breg`, `rstack`, `flow` and `flow-host`. Use the same binaries
throughout. Check both owner projects, read their original model reports
and reproduce the reviewed provider documents in a private directory.

```sh
set -eu
umask 077
D=$(mktemp -d)
P=products/flow/examples/directory-check
for owner in branches counters
do
  source_dir="products/flow/owners/directory-check/$owner"
  "$BIN/bregctl" check "$source_dir"
  "$BIN/bregctl" explain model "$source_dir" --format json > "$D/$owner.json"
  "$BIN/flow" export "products/flow/mappings/directory-check/$owner.json" \
    --owner-report "$D/$owner.json" --output "$D/breg.$owner.json"
  cmp "$D/breg.$owner.json" "$P/contracts/providers/breg.$owner.json"
done
"$BIN/flow" inspect "$P"
"$BIN/flow" test "$P" --deny-warnings
"$BIN/flow" build "$P" --output "$D/package" --deny-warnings
```

Review the two `native` pins, the input Record types and the coverage
table with the owners. The request contract `service.directory.json` is
authored by the requesting service. The two BReg exports come from the
respective owners. Keep the model reports private.

## Run the installed host

Follow the [integration prerequisites](../../integration/README.md).
Set `APPROVED` to the independently reviewed package digest, including
the `sha256:` prefix. Run as a regular user with `FLOW_PG_BIN` set.

```sh
"$BIN/flow" verify "$D/package" --digest "$APPROVED" --deny-warnings
python3 -u products/flow/integration/dual.py --bin-dir "$BIN" --expected-digest "$APPROVED"
```

The checker rejects a branch ID bound to the counter read. The test
starts two separate loopback BReg services and a development Flow host.
Before activation it checks refusals for a mismatched native revision,
a changed provider digest and a reader without the selected field. Only
the fixture editors seed data. The test checks all four combinations
through the installed host, compares HTTP and CLI receipts, replays each
request and checks the original rows and revisions at both owners. All
databases and runtime credentials are disposable.

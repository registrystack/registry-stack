# Hosted Evidence journey

Run from the repository root with the [local integration prerequisites](../README.md)
and matching Flow CLI and host. Put `evidence` and `evidencectl` alongside
the product binaries in `FLOW_BIN_DIR`. The standard Flow integration build
does not build these two commands. The helpers create fresh private
databases and run on loopback.

The private Evidence operations are opt-in. The shipped delivery binary leaves these routes disabled. Build the test-only participant once with the same Rust toolchain and checkout as the products. The launcher compiles an additional test alongside the existing PostgreSQL wallet fixture in a temporary directory. It uses that fixture's scoped operator, portal, local issuer, holder and delivery service. It registers a separate audience-scoped credential with signed status lists. The participant keeps credential material on its side of a private Unix socket.

```sh
export FLOW_BIN_DIR=/path/to/product/binaries
export FLOW_HOST_BIN_DIR=/path/to/flow/binaries
export FLOW_PG_BIN=/path/to/postgresql/bin
python3 -B products/flow/integration/evidence_journey/build_fixture.py \
    --output "$FLOW_BIN_DIR/evidence-flow-fixture"
cd products/flow/integration
python3 -B -m unittest -v test_evidence_journey
```

For an individual run, use the same developer entry point as the tests.

```sh
python3 -B evidence_journey.py --bin-dir "$FLOW_BIN_DIR" --flow-bin-dir "$FLOW_HOST_BIN_DIR" --case check
python3 -B evidence_journey.py --bin-dir "$FLOW_BIN_DIR" --flow-bin-dir "$FLOW_HOST_BIN_DIR" --case wallet
```

Both runs check private effects over a read-only TLS connection to the Flow ledger.

- `check` distinguishes verified true and false answers from registered absence
  (`not-established`). A source outage exhausts two attempts and leaves the
  run blocked with `attempt-budget`, without a finding.
- `wallet` recovers a lost offer reply and a lost lookup reply after confirmed
  issuance using the original operation key. Exchanging a token alone leaves
  the offer pending. After losing the presentation result, the driver restarts
  the host and verifies the original receipt.
- Before the owner publishes a list, a required status check exhausts its
  two attempts without a finding. The driver checks the change from current
  to suspended across the consent wait, then revocation. A separate owner
  grant for the same credential returns only `not-checked`. The driver also
  verifies withdrawal and owner expiry.

Use `--case filing` to isolate the installed register read and issuer verification. Add `--owners-only` to `check` or `wallet` to exercise the owners separately. The wallet control drops a real receipt reply and reopens the owner service and pool on the same database. These controls provide no hosted Evidence acceptance. The two hosted tests fail if the Evidence activities, installation variants or grants are missing.

## Changing a private Evidence generation

Upgrade the host and the [private owner](../../../evidence/fixtures/private-operations/README.md)
together. The existing `operations.generation` in the approved installation
pins the owner's catalogue. Keep that value for every access check, dispatch,
lookup and prevention on the original operation.

For `authority-denied` on a private Evidence step, check the original grant,
the approved generation and both peers' support for generation checks.
If the peers need an upgrade, upgrade them together. Reconcile only once
the original owner can confirm the same generation under a live grant.

1. Before [activating an upgrade](../../README.md#carry-signed-filings-across-an-upgrade),
   inspect each run in `inventory.open` on the active host with
   [authorised status access](../../README.md#investigate-uncertainty-and-stop-work).
   Match `step` to the affected Evidence binding and owner in the original
   plan. For each entry in `occurrences.details` without a `disposition`, list
   the run, opaque occurrence key, owner, `nextAction` and `cutoff` if present.
   If `step` is unavailable, keep the reference for investigation.
2. Settle each outstanding operation with its original owner while access
   remains valid. Check the owner receipt before retiring that generation.
   A stop can suppress unsent work. After a possible handoff, ask the original
   owner to confirm the outcome or an authorised closure.
3. If access ends or the peer cannot confirm the approved generation, leave
   that operation unresolved. Never reinstate revoked access, substitute a new
   fingerprint or send the request to the replacement. Keep the original
   references for the owner. Unrelated new runs can use the new installation
   once the upgrade is approved.

For example, set `PLAN` to the upgrade plan file and `STATUS` to the authorised
status response for one run. Replace the example step names and owner with
those from that run's original procedure. Repeat for each open run. A null
owner means the step could not be identified.

```sh
jq --slurpfile plan "$PLAN" --argjson owners '{"offer":"issuer","present":"issuer"}' '
  .run as $run | select($plan[0].inventory.open | index($run))
  | .occurrences.details | to_entries[]
  | select(.value.disposition == null)
  | .value.step as $step
  | select($step == null or $owners[$step] != null)
  | {run: $run, occurrence: .key, owner: (if $step then $owners[$step] else null end),
     nextAction: .value.nextAction, cutoff: .value.cutoff}
' "$STATUS"
```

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

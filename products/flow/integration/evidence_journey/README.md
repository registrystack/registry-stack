# Hosted Evidence journey

Run from the repository root with the reviewed product binaries, the matching Flow CLI and host, and an unused local PostgreSQL installation. The integration helpers create fresh private databases and run on loopback. Use the Flow integration Python environment with Python 3.11 or newer.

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

The `check` run inspects private, confirmed Boolean answers, registered absence and exhausted reads using a read-only TLS connection to the Flow ledger. The `wallet` run requires a confirmed issuance, drops the worker's lookup reply after consumption, restarts the installed host and checks the same receipt. It also checks a newly suspended status across the consent wait, revocation, withdrawal and owner expiry.

Use `--case filing` to isolate the installed register read and issuer verification. Add `--owners-only` to `check` or `wallet` to exercise the owners separately. The wallet control drops a real receipt reply and reopens the owner service and pool on the same database. These controls provide no hosted Evidence acceptance. The two hosted tests fail if the Evidence activities, installation variants or grants are missing.

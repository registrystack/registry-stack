# Reviewed change of address

Use the [local integration prerequisites](../README.md) and run from
`products/flow/integration` with `FLOW_PG_BIN` set. The two binary directories
can point to different builds. All services use disposable local data.

```sh
./build.sh
python3 -m unittest -v test_proposal_address
python3 proposal_address.py --bin-dir ../../../target/debug --flow-bin-dir ../../../target/debug
```

Use `--case automatic`, `--case manual` or `--case read-only` for one run.
With one case, `--expected-digest sha256:…` requires an exact package pin.
The driver checks the project with `flow check`, builds it, verifies the plan,
rejects an incorrect plan approval and activates the checked package. It
uses a fresh TLS database and restarts the installed host on that same plan.

| Case | Grants to Flow in BReg | Who applies the approved change |
| --- | --- | --- |
| `automatic` | Observer can get the proposal | BReg |
| `manual` | Observer can get. Executor can get and apply | Flow uses the executor after BReg reports eligibility |
| `read-only` | Observer can get the proposal | A human clerk after two further reconciliation checks |

The resident files through BReg. Its signed submission event starts one run
even when the sender retries. Flow reads the current projection and carries
the proposal ID, submission version and revision together. Each wait has a
24-hour budget and a three-second reconciliation interval.

BReg commissions Casework. Staff inspect the generated review context, ask
one question and approve only after receiving the resident's text answer.
Only the resident can answer this party-scoped ask. The driver checks that
another resident and an unrelated ask ID leave the original revision and
ask untouched. Flow uses service identities throughout.

The receiver keeps the actual applied event away from Flow. The installed
process must observe settlement through BReg before notifying the resident.
The driver checks a single application, record revision, answer, review,
Messaging receipt and SMS at the development gateway. Replay after restart
must preserve the activation, binding revision, package, operation keys and
terminal receipt.

## Independent owner checks

```sh
python3 proposal_address.py --owner-control --bin-dir ../../../target/debug --flow-bin-dir ../../../target/debug
```

This explicit mode installs only the current projection. It still checks
admission, tamper rejection and replay after restart. The driver calls the
actual owner APIs for review, answer, application where needed and delivery.
It provides no evidence of hosted Proposal waits, hosted Apply or hosted
notification. The default command fails if the supplied build lacks the
required activities.

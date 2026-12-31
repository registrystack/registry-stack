# Verify an execution upgrade

Use this check before replacing a worker that has queued starts, active waits
or operations awaiting owner evidence. Follow the [installation upgrade
procedure](../../crates/registry-flow/README.md#upgrading-an-installation) for
the actual ledger. Run the tests below only on disposable loopback databases.
They deliberately fail an activity acknowledgement and record protected test
state. Use invented inputs and a private output directory.

## Review and recover held runs

Review `inventory.open`, `inventory.incompatible` and `inventory.blocked`
alongside the package and binding digests. A missing prior for an unresolved
operation or withdrawal prevents activation. Supply
the original authorized runtime with `--prior` or settle the work on the
existing deployment. The runtime cannot borrow a grant from an older role.

A reviewed hold gives the run ID, revision, reason and `canCancel`. Apply
checks that exact set again after fencing admissions. If another run now
needs a hold, obtain a fresh plan. An approved hold keeps the original
admission, definition and owner operation identity. Other compatible runs
can proceed.

For `operator-restore`, restore the exact supported handler, original checked
deployment, grants and protected data. With the verified prior loaded,
issue an authorized `reconcile` command for the observed revision. This
starts a new generation and fences the previous worker. An unstarted held
run with `canCancel` can instead be cancelled by an authorized operator.
Any business claim, effect or pending stop rules out direct cancellation.

If a decision table applied the wrong rule, pause new admissions while the
owner reviews the affected filings. There is no command to restart an open
filing under a replacement rule. Reconciliation keeps the original package,
filing time and operation keys. Resolve outstanding owner effects before
choosing an authorized exit. Review and approve the corrected definition for
new work. Do not resubmit an affected filing to trigger a second decision.

## Expect a refusal for an earlier interpreter

Finish or cancel open runs of interpreter `1.0.0` on the build that started
them before upgrading. Ended runs stay readable until retention erases them.

Interpreter `2.1.0` refuses a ledger with a run of `2.0.0`, open or ended,
before the first write. `migrate`, `plan`, `apply` and `serve` report
`flow.deployment.history-unsupported`. Finish such work on the previous
version and start the current one with a new database. The test
`a_ledger_of_an_earlier_interpreter_is_refused_unchanged` covers the refusal.

## Prepare the previous writer

Use the repository's Rust toolchain, PostgreSQL 17 tools and Python 3.
Select the previous supported **source revision** in `PREVIOUS_WRITER`.
For an upgrade with open v2 work, use the revision that wrote that work.
It must include the v2 `current_writer` capture test.
Set `FLOW_TEST_SERVER_URL` to a numeric loopback URL including the local test
role and port, without a trailing slash or database name. Configure the
PostgreSQL tools for that same server and role using their normal connection
settings. Keep credentials out of the command line and logs. Start with
six distinct, unused database names. Run from the repository root.
Check for one passing test in each Cargo invocation. A missing test name
can return success with zero tests run.

```sh
set -eu
umask 077
: "${FLOW_TEST_SERVER_URL:?local test server required}"
previous="$(git rev-parse --verify "${PREVIOUS_WRITER:?previous source revision required}^{commit}")"
current="$(git rev-parse --verify HEAD)"
run="$(mktemp -d)"
export FLOW_TEST_REPLAY_DIR="$run/captures"
export FLOW_TEST_REPLAY_CHECKPOINT="$run/original.json"
export FLOW_TEST_V2_CHECKPOINT="$run/previous-captures/v2/expected.json"
mkdir "$run/previous" "$FLOW_TEST_REPLAY_DIR" "$run/previous-captures"
for db in flow_source flow_reference flow_upgrade flow_v2_source flow_v2_upgrade flow_current
do
    createdb "$db"
done
git archive --format=tar "$previous" | tar -C "$run/previous" -xf -
cp crates/registry-flow/tests/postgres_replay.rs "$run/previous/crates/registry-flow/tests/"
cp crates/registry-flow/tests/support/message.rs "$run/previous/crates/registry-flow/tests/support/"
replay_test() {
    cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
        -p registry-flow --features postgres-test "$@"
}
(
    cd "$run/previous"
    sha256sum crates/registry-flow/Cargo.lock crates/registry-flow/tests/postgres_replay.rs \
        crates/registry-flow/tests/support/message.rs crates/registry-flow/tests/support/replay_capture.rs
    export FLOW_TEST_DATABASE_URL="$FLOW_TEST_SERVER_URL/flow_source"
    replay_test --test postgres_replay -- --ignored --exact previous_supported_writer
    export FLOW_TEST_DATABASE_URL="$FLOW_TEST_SERVER_URL/flow_v2_source"
    export FLOW_TEST_WRITER_REVISION="$previous"
    export FLOW_TEST_REPLAY_DIR="$run/previous-captures"
    replay_test --lib -- --ignored --exact engine::replay_capture::current_writer
)
pg_dump -Fc -f "$run/source.dump" flow_source
pg_dump -Fc -f "$run/v2.dump" flow_v2_source
sha256sum "$run/source.dump" "$FLOW_TEST_REPLAY_CHECKPOINT" "$run/v2.dump" "$FLOW_TEST_V2_CHECKPOINT"
```

Copy only the replay test and its message fixture. The writer uses the old production sources
and locked engine and PostgreSQL provider versions. Retain the source
revision, lockfile, driver and binary digests with the dump and checkpoint.
The message test creates an uninterrupted control, a blocked notification reply
with a 24-hour appointment, and an admitted, unstarted run. It verifies
that PostgreSQL redelivers the same activity after the lost acknowledgement
and the receiver sees a single dispatch. Ten idle sweeps leave history
unchanged. Complete the next check before the appointment. Use a fresh
writer if it expires.

## Compare both readers

Each reader starts from its own complete copy of the old database. Leave
the writer databases untouched. Keep `flow_reference` on the previous reader's
schema. The comparison reads its results in one read-only transaction.
Only the new reader migrates `flow_upgrade` and `flow_v2_upgrade` and checks
that they meet the current serving requirements.

The two message tests resume the wait by lookup, handle duplicate wakes, start the
queued ticket and assert that the original receipts, operation identities,
bindings and versions survive.

The following commands omit grants for disposable development databases.
For a [production restore](../../crates/registry-flow/README.md#backup-and-recovery),
keep the grants for the serving login.

```sh
for db in flow_reference flow_upgrade
do
    pg_restore --single-transaction --exit-on-error --no-owner --no-acl \
        -d "$db" "$run/source.dump"
done
export FLOW_TEST_REPLAY_REFERENCE_URL="$FLOW_TEST_SERVER_URL/flow_reference"
(
    cd "$run/previous"
    export FLOW_TEST_DATABASE_URL="$FLOW_TEST_REPLAY_REFERENCE_URL"
    replay_test --test postgres_replay -- --exact versioned_starts_wait_replay_and_cached_redelivery
)
export FLOW_TEST_DATABASE_URL="$FLOW_TEST_SERVER_URL/flow_upgrade"
replay_test --test postgres_replay -- --exact versioned_starts_wait_replay_and_cached_redelivery
export FLOW_TEST_WRITER_REVISION="$previous"
replay_test --lib -- --ignored --exact engine::replay_capture::previous_writer
pg_restore --single-transaction --exit-on-error --no-owner --no-acl \
    -d flow_v2_upgrade "$run/v2.dump"
export FLOW_TEST_DATABASE_URL="$FLOW_TEST_SERVER_URL/flow_v2_upgrade"
replay_test --lib -- --ignored --exact engine::replay_capture::previous_v2_reader
folder="$FLOW_TEST_REPLAY_DIR/previous-v2"
python3 products/flow/integration/execution_replay.py \
    "$FLOW_TEST_V2_CHECKPOINT" "$folder/actual.json" --restart-dir "$folder/restarts"
```

The previous reader supplies the recorded observations, timer deadlines
and opaque completion receipts. The upgraded reader must independently
produce the same tickets, admission identities, operation keys, request
digests, protected commands and owner evidence. Fresh wall-clock readings
and new terminal UUIDs belong to each separate live run. Replay uses the
exact original observed times and receipts. It never substitutes a new
time for an existing appointment.

The v2 reader migrates the restored ledger, checks the previous writer's
captured projections against the stored history and latest state, and replays
every decision before resuming the original wait. Sending the same hint twice
must produce one new turn and preserve the appointment. The offline comparison
uses the previous writer's expected file directly.

## Check the current writer and restart boundaries

```sh
export FLOW_TEST_DATABASE_URL="$FLOW_TEST_SERVER_URL/flow_current"
export FLOW_TEST_WRITER_REVISION="$current"
replay_test --lib -- --ignored --exact engine::replay_capture::current_writer
for version in delivery v2
do
    folder="$FLOW_TEST_REPLAY_DIR/$version"
    python3 products/flow/integration/execution_replay.py \
        "$folder/expected.json" "$folder/actual.json" --restart-dir "$folder/restarts"
done
```

The current writer uses the checked [waiting-room project](examples/waiting-room/flow.yaml).
A PostgreSQL test trigger records each business projection in its own
commit transaction. The cases cover admission with a protected machine
producer, a child returning to its parent, and a 14-day wait. The test
stops after the actual appointment is durable. It does not claim that 14
days elapsed.

At each decision boundary the reference comes from PostgreSQL. The reader
restores the recorded package, checks the input and producer digest, invokes
the registered handler through Duroxide replay, and reruns the checked
business decision. A subscription and timer committed together form one
wait boundary. Each restart file reruns an inclusive suffix independently.
A mismatch in an intermediate decision fails the check even if the final
outcome matches.

Keep the capture files private. They include the synthetic inputs,
operation requests and verified responses needed for replay. Use the
checker diagnostics, counts and artifact digests for reporting. This
test receiver demonstrates worker recovery. Verify real product owner
effects separately.

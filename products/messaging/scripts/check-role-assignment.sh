#!/usr/bin/env bash
# The native Messaging role-assignment check behind `rstack dev check`. It runs
# the registry-rstack-dev test that reads the starter package's access
# profiles through a matching messagingctl and requires the operations profile
# to keep its exact scopes without an actor selector. The default test run
# ignores that test because it needs the built binary.
#
# The check fails unless exactly that one test runs and passes, so a skipped,
# renamed or filtered-out test cannot pass silently.
#
# MESSAGINGCTL_BIN names the messagingctl built from this tree, as an absolute
# path. CARGO, when set, names the cargo to run.
set -euo pipefail

test_name=dev_facts::tests::offline_messaging_native_facts_retain_actorless_owner_profile

fail() {
  printf 'check-role-assignment: %s\n' "$1" >&2
  exit 1
}

messagingctl=${MESSAGINGCTL_BIN:-}
if [[ "$messagingctl" != /* || ! -f "$messagingctl" || ! -x "$messagingctl" ]]; then
  fail "MESSAGINGCTL_BIN must name the messagingctl built from this tree by absolute path (got '${messagingctl}')"
fi

status=0
output=$(
  RSTACK_MESSAGINGCTL_BIN="$messagingctl" "${CARGO:-cargo}" test --locked -p registry-rstack-dev --lib \
    -- --ignored --exact "$test_name" 2>&1 | tee /dev/stderr
) || status=$?

if ((status != 0)); then
  fail "the role-assignment test run failed (exit ${status})"
fi
passed=$(grep -cx "test ${test_name} \.\.\. ok" <<<"$output" || true)
summaries=$(grep -c '^test result: ok\. 1 passed; 0 failed; 0 ignored;' <<<"$output" || true)
if [[ "$passed" != 1 || "$summaries" != 1 ]]; then
  fail "expected exactly one passing run of ${test_name}; it was skipped, filtered out or run more than once"
fi
printf 'check-role-assignment: %s passed\n' "$test_name" >&2

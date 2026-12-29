#!/usr/bin/env bash
# Self-test of `check-role-assignment.sh`. A stand-in cargo prints the output
# of one test run at a time, so this proves without a build that the check
# passes only on exactly one passing run of the named test, and that it hands
# the test the notificationsctl it was given.
set -euo pipefail

CDPATH=''
scripts_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
check="$scripts_directory/check-role-assignment.sh"
sandbox=$(mktemp -d)
stand_in="$sandbox/cargo"
notificationsctl="$sandbox/notificationsctl"
arguments="$sandbox/arguments"
cleanup() {
  rm -f "$stand_in" "$notificationsctl" "$arguments"
  rmdir "$sandbox"
}
trap cleanup EXIT

test_name=dev_facts::tests::offline_notifications_native_facts_retain_actorless_owner_profile
printf '#!/bin/sh\nexit 0\n' >"$notificationsctl"
chmod +x "$notificationsctl"

# The stand-in records its arguments and the binary it was handed, then prints
# STAND_IN_OUTPUT and exits with STAND_IN_EXIT.
cat >"$stand_in" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$@" "RSTACK_NOTIFICATIONSCTL_BIN=${RSTACK_NOTIFICATIONSCTL_BIN:-}" >"$STAND_IN_ARGUMENTS"
printf '%b' "$STAND_IN_OUTPUT"
exit "${STAND_IN_EXIT:-0}"
EOF
chmod +x "$stand_in"

failures=0

run_check() {
  local output=$1 exit_status=$2 binary=$3
  CARGO="$stand_in" NOTIFICATIONSCTL_BIN="$binary" STAND_IN_ARGUMENTS="$arguments" \
    STAND_IN_OUTPUT="$output" STAND_IN_EXIT="$exit_status" "$check" >/dev/null 2>&1
}

expect() {
  local want=$1 label=$2 output=$3 exit_status=${4:-0} binary=${5-$notificationsctl}
  local got=pass
  run_check "$output" "$exit_status" "$binary" || got=fail
  if [[ "$got" == "$want" ]]; then
    printf 'ok: %s\n' "$label"
  else
    printf 'FAIL: %s (expected %s, got %s)\n' "$label" "$want" "$got" >&2
    failures=$((failures + 1))
  fi
}

one_pass="running 1 test\ntest ${test_name} ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 211 filtered out\n"

expect pass "one passing run of the named test" "$one_pass"
expect fail "no test ran" "running 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 212 filtered out\n"
expect fail "the test was ignored" "running 1 test\ntest ${test_name} ... ignored\n\ntest result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 211 filtered out\n"
expect fail "the test failed" "running 1 test\ntest ${test_name} ... FAILED\n\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 211 filtered out\n" 101
expect fail "cargo failed after printing a pass" "$one_pass" 101
expect fail "another test passed instead" "running 1 test\ntest dev_facts::tests::another ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 211 filtered out\n"
expect fail "two test binaries each ran it" "${one_pass}${one_pass}"
expect fail "no notificationsctl was given" "$one_pass" 0 ""
expect fail "a relative notificationsctl" "$one_pass" 0 "target/debug/notificationsctl"
expect fail "a missing notificationsctl" "$one_pass" 0 "$sandbox/missing"

run_check "$one_pass" 0 "$notificationsctl"
expected_arguments=$(printf '%s\n' test --locked -p registry-rstack-dev --lib -- --ignored --exact "$test_name" "RSTACK_NOTIFICATIONSCTL_BIN=$notificationsctl")
if [[ "$(cat "$arguments")" == "$expected_arguments" ]]; then
  printf 'ok: runs the one ignored test exactly, with the notificationsctl it was given\n'
else
  printf 'FAIL: the test command was:\n%s\n' "$(cat "$arguments")" >&2
  failures=$((failures + 1))
fi

if ((failures > 0)); then
  printf '%d role-assignment check case(s) failed\n' "$failures" >&2
  exit 1
fi
printf 'all role-assignment check cases passed\n'

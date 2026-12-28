#!/usr/bin/env bash
set -euo pipefail

# Without an option the whole suite runs. CI runs its two halves on two hosts:
# --runtime runs the PostgreSQL test targets, and --rest the database tests that
# other targets hold and the native Scheduling tests.
if [[ "$#" -gt 1 || ("$#" -eq 1 && "$1" != --runtime && "$1" != --rest) ]]; then
	printf 'Usage: %s [--runtime | --rest]\n' "$0" >&2
	exit 2
fi
part=${1:-}

# All databases must be disposable and dedicated to this synthetic test suite.
: "${COORDINATOR_TEST_DATABASE_URL:?set the disposable local coordinator database URL}"
: "${COORDINATOR_MESSAGING_TEST_DATABASE_URL:?set a separate disposable local Messaging database URL}"
: "${COORDINATOR_SCHEDULING_TEST_DATABASE_URL:?set a separate disposable local Scheduling database URL}"
if [[ "$COORDINATOR_TEST_DATABASE_URL" == "$COORDINATOR_MESSAGING_TEST_DATABASE_URL" ||
	"$COORDINATOR_TEST_DATABASE_URL" == "$COORDINATOR_SCHEDULING_TEST_DATABASE_URL" ||
	"$COORDINATOR_MESSAGING_TEST_DATABASE_URL" == "$COORDINATOR_SCHEDULING_TEST_DATABASE_URL" ]]; then
	printf '%s\n' "Coordinator, Messaging, and Scheduling tests require distinct disposable databases." >&2
	exit 1
fi

cd "$(dirname "$0")/../../.."
export CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0
export CARGO_PROFILE_TEST_DEBUG=0
# Compose through independently built product executables, never runtime
# dev-dependencies. Tests refuse missing binaries rather than skipping coverage.
coordinator_test_target=$(cargo metadata --locked --no-deps --format-version 1 |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')

# Both halves start Messaging. Only the native Scheduling tests start Scheduling.
cargo build --locked -p registry-messaging -p registry-messagingctl \
	--features registry-messaging/postgres-test --bin messaging --bin messagingctl
export COORDINATOR_MESSAGING_BIN="$coordinator_test_target/debug/messaging"
export COORDINATOR_MESSAGINGCTL_BIN="$coordinator_test_target/debug/messagingctl"

if [[ "$part" != --rest ]]; then
	cargo test --locked -p registry-coordinator --features postgres-test \
		--test postgres_state --test sealed_definitions --test calendar_limits --test service_deadline --test recovery_audit --test read_lease_recovery \
		--test messaging_integration --test process_restart --test worker_kill --test command_order \
		--test deployment_postgres --test refusal_golden --test review_wait_postgres \
		--test external_wait_postgres --test larger_replies_postgres --test external_command_postgres --test service_function_postgres \
		--test follow_up_confirmation_postgres \
		--test standalone_review_postgres --test correction_postgres --test repeated_checks_postgres \
		--test compare_worker_postgres \
		--test run_find_postgres \
		--test read_in_force_postgres --test breg_proposal_wait_postgres \
		--test calendar_trigger_authoring
fi

if [[ "$part" != --runtime ]]; then
	cargo build --locked -p registry-scheduling -p registry-schedulingctl \
		--features registry-scheduling/postgres-test,registry-schedulingctl/postgres-test \
		--bin scheduling --bin schedulingctl
	export COORDINATOR_SCHEDULING_BIN="$coordinator_test_target/debug/scheduling"
	export COORDINATOR_SCHEDULINGCTL_BIN="$coordinator_test_target/debug/schedulingctl"
	# The package tests run the rest of these two targets, which need no database.
	# .github/scripts/test_ci_changes.py holds the filters to the gated tests.
	cargo test --locked -p registry-coordinator --features postgres-test --lib -- --include-ignored \
		worker::leased_wait_deadline_tests:: worker::leased_withdrawal_tests:: event_trigger::tests::postgres:: \
		a_restart_consumes_only_the_committed_fresh_finding_and_never_resends \
		store::continuity::tests:: doctor_says_not_known_when_it_finds_no_session_of_its_own lanes::postgres_tests:: pair_is_sealed_and_erased_with_the_payload \
		activation_changes_fence_real_worker_transactions_before_the_cached_refresh
	cargo test --locked -p registry-coordinator --features postgres-test --test procedure_draft -- \
		examples::runtime:: observations::runtime:: water::runtime::
	cargo test --locked -p registry-coordinator --features postgres-test \
		--test scheduling_event_native --test scheduling_grant_native -- --ignored --nocapture
fi

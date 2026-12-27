#!/usr/bin/env bash
set -euo pipefail

if [[ "$#" -gt 1 || ("$#" -eq 1 && "$1" != --reminder && "$1" != --disposition) ]]; then
	printf 'Usage: %s [--reminder | --disposition]\n' "$0" >&2
	exit 2
fi

# All databases must be disposable and dedicated to this synthetic test suite.
: "${COORDINATOR_TEST_DATABASE_URL:?set the disposable local coordinator database URL}"
: "${COORDINATOR_CASEWORK_TEST_DATABASE_URL:?set a separate disposable local Casework database URL}"
if [[ "$COORDINATOR_TEST_DATABASE_URL" == "$COORDINATOR_CASEWORK_TEST_DATABASE_URL" ]]; then
	printf '%s\n' "Coordinator and Casework tests require distinct disposable databases." >&2
	exit 1
fi
if [[ "${1:-}" == --reminder ]]; then
	: "${COORDINATOR_MESSAGING_TEST_DATABASE_URL:?set a third disposable local Messaging database URL}"
	if [[ "$COORDINATOR_MESSAGING_TEST_DATABASE_URL" == "$COORDINATOR_TEST_DATABASE_URL" ||
		"$COORDINATOR_MESSAGING_TEST_DATABASE_URL" == "$COORDINATOR_CASEWORK_TEST_DATABASE_URL" ]]; then
		printf '%s\n' "The reminder test requires three distinct disposable databases." >&2
		exit 1
	fi
fi

cd "$(dirname "$0")/../../.."
export CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0
export CARGO_PROFILE_TEST_DEBUG=0

# Compose through independently built Casework and Coordinator executables,
# never runtime dev-dependencies. Preserve caller CARGO_TARGET_DIR and
# CARGO_BUILD_BUILD_DIR, and never clean shared build directories.
if [[ "${1:-}" == --disposition ]]; then
	# One command, so Casework compiles beside the Base Registry Engine.
	cargo build --locked -p registry-casework -p registry-caseworkctl \
		-p registry-breg -p registry-bregctl \
		--features registry-breg/runtime,registry-breg/postgres-test \
		--bin casework --bin caseworkctl --bin breg --bin bregctl
else
	cargo build --locked -p registry-casework -p registry-caseworkctl \
		--bin casework --bin caseworkctl
fi
cargo build --locked -p registry-coordinator --features postgres-test \
	--bin coordinator --bin coordinatorctl

coordinator_test_target=$(cargo metadata --locked --no-deps --format-version 1 |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
export COORDINATOR_CASEWORK_BIN="$coordinator_test_target/debug/casework"
export COORDINATOR_CASEWORKCTL_BIN="$coordinator_test_target/debug/caseworkctl"

if [[ "${1:-}" == --reminder ]]; then
	cargo build --locked -p registry-messaging -p registry-messagingctl \
		--features registry-messaging/postgres-test --bin messaging --bin messagingctl
	export COORDINATOR_MESSAGING_BIN="$coordinator_test_target/debug/messaging"
	export COORDINATOR_MESSAGINGCTL_BIN="$coordinator_test_target/debug/messagingctl"
	cargo test --locked -p registry-coordinator --features postgres-test \
		--test messaging_integration authored_decision_reminder_sends_one_accepted_office_notice_through_restart_and_zero_when_settled_before_due \
		-- --ignored --exact
	cargo test --locked -p registry-coordinator --features postgres-test \
		--test owner_question_native late_answers_count_and_one_notice_goes_to_the_named_office \
		-- --ignored --exact
	exit 0
fi

if [[ "${1:-}" == --disposition ]]; then
	export COORDINATOR_BREG_BIN="$coordinator_test_target/debug/breg"
	export COORDINATOR_BREGCTL_BIN="$coordinator_test_target/debug/bregctl"
	cargo test --locked -p registry-coordinator --features postgres-test \
		--test reviewed_disposition_native -- --nocapture
	cargo test --locked -p registry-coordinator --features postgres-test \
		--test reviewed_disposition_native -- --ignored --nocapture
	exit 0
fi

# Run both exercises. Each uses its promoted starter unless the caller sets
# COORDINATOR_OFFICE_ANSWER_CANDIDATE_DIR or COORDINATOR_OFFICE_DECISION_CANDIDATE_DIR
# to the corresponding checked project.
cargo test --locked -p registry-coordinator --features postgres-test \
	--test office_answer_native -- --nocapture
cargo test --locked -p registry-coordinator --features postgres-test \
	--test office_answer_native -- --ignored --nocapture
cargo test --locked -p registry-coordinator --features postgres-test \
	--test owner_question_native -- --ignored --nocapture \
	--skip late_answers_count_and_one_notice_goes_to_the_named_office
cargo test --locked -p registry-coordinator --features postgres-test \
	--test repeated_checks_postgres -- --ignored
cargo test --locked -p registry-coordinator --features postgres-test \
	--test withdrawal_native -- --ignored --nocapture

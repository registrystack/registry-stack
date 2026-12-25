#!/usr/bin/env bash
set -euo pipefail

# Uses new random namespaces only. Never point these at institutional databases.
: "${COORDINATOR_TEST_DATABASE_URL:?set the disposable Coordinator database URL}"
: "${COORDINATOR_MESSAGING_TEST_DATABASE_URL:?set a separate disposable Messaging database URL}"
if [[ "$COORDINATOR_TEST_DATABASE_URL" == "$COORDINATOR_MESSAGING_TEST_DATABASE_URL" ]]; then
  echo "Coordinator and Messaging tests require distinct disposable databases." >&2
  exit 1
fi
: "${COORDINATOR_PG_DUMP:=pg_dump}"
: "${COORDINATOR_PSQL:=psql}"
export COORDINATOR_PG_DUMP COORDINATOR_PSQL
"$COORDINATOR_PG_DUMP" --version
"$COORDINATOR_PSQL" --version
cd "$(dirname "$0")/../../.."
export CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0
export CARGO_PROFILE_TEST_DEBUG=0
# Compose through independently built Messaging executables, never a runtime
# dev-dependency. Tests refuse missing binaries rather than skipping coverage.
cargo build --locked -p registry-messaging -p registry-messagingctl \
  --features registry-messaging/postgres-test --bin messaging --bin messagingctl
coordinator_test_target=$(cargo metadata --locked --no-deps --format-version 1 | \
  python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
export COORDINATOR_MESSAGING_BIN="$coordinator_test_target/debug/messaging"
export COORDINATOR_MESSAGINGCTL_BIN="$coordinator_test_target/debug/messagingctl"
cargo test --locked -p registry-coordinator --features postgres-test \
  --test messaging_integration restoring_an_older_backup_cannot_repeat_a_real_accepted_message \
  -- --ignored --exact
cargo test --locked -p registry-coordinator --features postgres-test \
  --test deployment_postgres restoring_a_two_flow_backup_keeps_every_flow_and_its_runs \
  -- --ignored --exact
cargo test --locked -p registry-coordinator --features postgres-test \
  --test deployment_postgres applied_settings::a_loaded_dump_keeps_the_applied_settings \
  -- --ignored --exact
cargo test --locked -p registry-coordinator --features postgres-test \
  --test postgres_state first_send::a_loaded_dump_holds_a_command_in_doubt \
  -- --ignored --exact
cargo test --locked -p registry-coordinator --features postgres-test \
  --test postgres_state first_send::a_dump_of_the_data_alone_looks_like_the_same_database \
  -- --ignored --exact

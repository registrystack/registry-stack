#!/usr/bin/env bash
set -euo pipefail

# Each installed-host test needs an empty ledger and exclusive use of it.
image='docker.io/library/postgres:17.11@sha256:67f41722b7a8cbdb868a44a4995c846eddfdc2973bccb291ce937dce88ad5675'
password="$(openssl rand -hex 24)"
container="$(POSTGRES_PASSWORD="$password" docker run --detach --rm \
	--env POSTGRES_PASSWORD --publish 127.0.0.1::5432 "$image")"
trap 'docker stop "$container" >/dev/null' EXIT
endpoint="$(docker port "$container" 5432/tcp)"
[[ "$endpoint" =~ ^127\.0\.0\.1:[0-9]+$ ]]

# The temporary server during image initialization only accepts sockets.
deadline=$((SECONDS + 60))
until docker exec "$container" pg_isready -h 127.0.0.1 -U postgres >/dev/null; do
	if ((SECONDS >= deadline)); then
		printf 'Flow PostgreSQL fixture did not become ready\n' >&2
		exit 1
	fi
	sleep 1
done

run_case() {
	local database="$1" test_path="$2"
	docker exec "$container" createdb -U postgres "$database"
	if [[ "$database" == repeatable ]]; then
		docker exec "$container" psql -U postgres -v ON_ERROR_STOP=1 \
			-c "ALTER DATABASE repeatable SET default_transaction_isolation = 'repeatable read'"
	fi
	FLOW_TEST_DATABASE_URL="postgresql://postgres:$password@$endpoint/$database" \
		cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
		-p registry-flow-host --features schema --lib "$test_path" -- --ignored --exact |
		awk '{print} /^test result: ok\. 1 passed;/ {passed=1} END {exit !passed}'
}

run_case endpoint bootstrap::carry::changed_endpoint_must_not_strand_a_prior_run
run_case projection bootstrap::carry::changed_projection_must_not_strand_a_prior_run
run_case original bootstrap::carry::open_runs_require_the_original_installation
run_case repeatable bootstrap::carry::activation_rechecks_admission_under_repeatable_read

# The runtime tests restart the worker and expect an empty run history.
docker exec "$container" createdb -U postgres http_runtime
FLOW_TEST_DATABASE_URL="postgresql://postgres:$password@$endpoint/http_runtime" \
	cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
	--features postgres-test --test http_runtime
docker exec "$container" createdb -U postgres notification
FLOW_TEST_DATABASE_URL="postgresql://postgres:$password@$endpoint/notification" \
	cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
	--features postgres-test --test notification
docker exec "$container" createdb -U postgres postgres_recovery
FLOW_TEST_DATABASE_URL="postgresql://postgres:$password@$endpoint/postgres_recovery" \
	cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
	--features postgres-test --test postgres_recovery

# Each delivery test creates its own schema, including the backing owner stores.
docker exec "$container" createdb -U postgres delivery
FLOW_DELIVERY_TEST_DATABASE_URL="postgresql://postgres:$password@$endpoint/delivery" \
	cargo test --locked -p registry-flow-delivery --features postgres-test \
	--test owner_delivery --test postgres_handoff

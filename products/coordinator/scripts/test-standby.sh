#!/usr/bin/env bash
set -euo pipefail

# Starts a PostgreSQL primary and a streaming standby of its own, promotes the
# standby and checks that Coordinator does not repeat a command in doubt there.
# A plain copy of the files of the primary shows what this check cannot notice.
# All listen on this machine only, hold synthetic rows and end with the script.
image=${COORDINATOR_TEST_POSTGRES_IMAGE:-postgres:17.11}
name=coordinator-standby-$$
primary=$name-primary
standby=$name-standby
copy=$name-copy

clean_up() {
	docker rm --force --volumes "$copy" "$standby" "$primary" >/dev/null 2>&1 || true
	docker network rm "$name" >/dev/null 2>&1 || true
}
trap clean_up EXIT

wait_for() {
	local container=$1
	for _ in $(seq 60); do
		if docker exec "$container" pg_isready --quiet --host 127.0.0.1 --username postgres; then
			return
		fi
		sleep 1
	done
	printf 'PostgreSQL in %s did not start.\n' "$container" >&2
	docker logs --tail 20 "$container" >&2
	exit 1
}

url_of() {
	local address
	address=$(docker port "$1" 5432/tcp)
	printf 'postgres://postgres@%s/postgres' "$address"
}

# Without a password: only this machine and the network of these two reach them.
docker network create "$name" >/dev/null
docker run --detach --name "$primary" --network "$name" --publish 127.0.0.1::5432 \
	--env POSTGRES_HOST_AUTH_METHOD=trust "$image" >/dev/null
wait_for "$primary"
docker exec --user postgres "$primary" bash -c \
	'printf "host replication all all trust\n" >>"$PGDATA/pg_hba.conf"'
docker exec "$primary" psql --quiet --username postgres --output /dev/null \
	--command 'SELECT pg_reload_conf()'

# No checkpoint ends soon, so after the switch the control file still names the
# timeline of the primary, as on a busy standby.
docker run --detach --name "$standby" --network "$name" --publish 127.0.0.1::5432 \
	--user postgres --env PRIMARY="$primary" --entrypoint bash "$image" -c '
		pg_basebackup --host "$PRIMARY" --username postgres --pgdata "$PGDATA" \
			--write-recovery-conf --checkpoint fast &&
		chmod 0700 "$PGDATA" &&
		exec postgres -c checkpoint_timeout=1h -c max_wal_size=4GB' >/dev/null
wait_for "$standby"

# The test has to save a command before the files are copied, so the copy waits
# until the test creates the table `copy_now`. It then starts without a signal.
docker run --detach --name "$copy" --network "$name" --publish 127.0.0.1::5432 \
	--user postgres --env PRIMARY="$primary" --entrypoint bash "$image" -c '
		until [[ $(psql --host "$PRIMARY" --username postgres --no-align --tuples-only \
			--command "SELECT to_regclass(\$\$public.copy_now\$\$) IS NOT NULL") == t ]]; do
			sleep 0.2
		done
		pg_basebackup --host "$PRIMARY" --username postgres --pgdata "$PGDATA" \
			--checkpoint fast &&
		chmod 0700 "$PGDATA" &&
		exec postgres' >/dev/null

COORDINATOR_TEST_COPY_URL=$(url_of "$copy")
COORDINATOR_TEST_PRIMARY_URL=$(url_of "$primary")
COORDINATOR_TEST_STANDBY_URL=$(url_of "$standby")
export COORDINATOR_TEST_COPY_URL COORDINATOR_TEST_PRIMARY_URL COORDINATOR_TEST_STANDBY_URL

cd "$(dirname "$0")/../../.."
export CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0
export CARGO_PROFILE_TEST_DEBUG=0
cargo test --locked -p registry-coordinator --features postgres-test \
	--test postgres_state first_send::a_plain_copy_of_the_files_looks_like_the_same_database \
	-- --ignored --exact
cargo test --locked -p registry-coordinator --features postgres-test \
	--test postgres_state first_send::a_promoted_standby_holds_a_command_in_doubt \
	-- --ignored --exact

#!/usr/bin/env bash
set -euo pipefail

THUNDERID_DB_PASSWORD=$(</run/postgres/thunderid-password)
if [[ -z "$THUNDERID_DB_PASSWORD" ]]; then
  printf 'Provide the ThunderID database password in /run/postgres/thunderid-password.\n' >&2
  exit 1
fi
export THUNDERID_DB_PASSWORD
psql --username postgres --dbname postgres --set ON_ERROR_STOP=1 <<'SQL'
SET log_min_error_statement = panic;
\getenv thunderid_password THUNDERID_DB_PASSWORD
CREATE ROLE thunderid LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'thunderid_password';
CREATE DATABASE thunderid_config OWNER thunderid;
CREATE DATABASE thunderid_runtime_transient OWNER thunderid;
CREATE DATABASE thunderid_entity OWNER thunderid;
CREATE DATABASE thunderid_runtime_persistent OWNER thunderid;
REVOKE CONNECT ON DATABASE thunderid_config, thunderid_runtime_transient, thunderid_entity, thunderid_runtime_persistent FROM PUBLIC;
SQL
unset THUNDERID_DB_PASSWORD

for database in config entity runtime_transient runtime_persistent; do
  psql --username postgres --dbname "thunderid_$database" --set ON_ERROR_STOP=1 \
    --command 'SET ROLE thunderid' --file "/run/postgres/schema/$database.sql"
done

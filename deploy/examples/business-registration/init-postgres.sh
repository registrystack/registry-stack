#!/usr/bin/env bash
set -euo pipefail

# Export one password for psql's \getenv, refusing a missing or empty file.
export_password() {
  local variable=$1 file=/run/postgres/$2 description=$3 value
  value=$(<"$file")
  if [[ -z "$value" ]]; then
    printf 'Provide the %s in %s.\n' "$description" "$file" >&2
    exit 1
  fi
  export "$variable=$value"
}

export_password THUNDERID_DB_PASSWORD thunderid-password 'ThunderID database password'
# Session's migration owns its database. Its runtime role may only connect
# until Session's own migration grants it the store's tables.
export_password SESSION_MIGRATION_DB_PASSWORD session-migration-password 'Session migration database password'
export_password SESSION_RUNTIME_DB_PASSWORD session-runtime-password 'Session runtime database password'
psql --username postgres --dbname postgres --set ON_ERROR_STOP=1 <<'SQL'
SET log_min_error_statement = panic;
\getenv thunderid_password THUNDERID_DB_PASSWORD
CREATE ROLE thunderid LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'thunderid_password';
CREATE DATABASE thunderid_config OWNER thunderid;
CREATE DATABASE thunderid_runtime_transient OWNER thunderid;
CREATE DATABASE thunderid_entity OWNER thunderid;
CREATE DATABASE thunderid_runtime_persistent OWNER thunderid;
REVOKE CONNECT ON DATABASE thunderid_config, thunderid_runtime_transient, thunderid_entity, thunderid_runtime_persistent FROM PUBLIC;
\getenv session_migration_password SESSION_MIGRATION_DB_PASSWORD
\getenv session_runtime_password SESSION_RUNTIME_DB_PASSWORD
CREATE ROLE session_migration LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'session_migration_password';
CREATE ROLE session_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'session_runtime_password';
CREATE DATABASE session OWNER session_migration;
REVOKE CONNECT ON DATABASE session FROM PUBLIC;
GRANT CONNECT ON DATABASE session TO session_runtime;
SQL
unset THUNDERID_DB_PASSWORD SESSION_MIGRATION_DB_PASSWORD SESSION_RUNTIME_DB_PASSWORD

for database in config entity runtime_transient runtime_persistent; do
  psql --username postgres --dbname "thunderid_$database" --set ON_ERROR_STOP=1 \
    --command 'SET ROLE thunderid' --file "/run/postgres/schema/$database.sql"
done

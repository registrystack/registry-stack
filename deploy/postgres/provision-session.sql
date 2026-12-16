SELECT 'CREATE ROLE session_migration LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS'
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'session_migration') \gexec
SELECT 'CREATE ROLE session_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS'
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'session_runtime') \gexec
DO $$
BEGIN
  IF EXISTS (
    SELECT FROM pg_roles
    WHERE rolname IN ('session_migration', 'session_runtime')
      AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolinherit OR rolbypassrls OR NOT rolcanlogin)
  ) THEN
    RAISE EXCEPTION 'Session local roles need unprivileged LOGIN and NOINHERIT';
  END IF;
  IF EXISTS (
    SELECT FROM pg_database
    WHERE datname = 'session'
      AND pg_get_userbyid(datdba) <> 'session_migration'
  ) THEN
    RAISE EXCEPTION 'The session database exists with another owner. Review it before preparing Session';
  END IF;
END
$$;
-- Session's migration role owns its database and creates the store's tables
-- at start. Session then grants the runtime role those tables itself.
SELECT 'CREATE DATABASE session OWNER session_migration'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'session') \gexec

-- PostgreSQL grants every role CONNECT on a database through PUBLIC.
-- Revoking it limits the session database to its owner and the runtime role.
REVOKE ALL ON DATABASE session FROM PUBLIC;
GRANT CONNECT ON DATABASE session TO session_runtime;

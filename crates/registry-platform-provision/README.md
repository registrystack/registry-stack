# Registry Platform Provision

`registry-platform-provision` plans and provisions PostgreSQL databases for
products and for service functions.

## Product databases

A product describes itself as data (`ProductDatabase`) and names its roles and
database (`ProvisionTarget`). The plan covers migration and runtime login
roles, an isolated database closed to `PUBLIC`, the schema layout the
product's migrations expect and optional `btree_gist` and PostGIS extensions.

- `plan` builds the statements. A statement with a `Probe` runs only when its
  object is absent. A grant, revoke or connection switch has no probe and is
  safe to run again. A single-role target (one name for both roles) plans one
  role.
- `render_script` prints the plan for an administrator to review and run with
  `psql`. The script holds no password and no password verifier: each login
  role is followed by a `\password` line, a statement that needs a superuser
  is marked, and the script stops at the first error. A role or database name
  with a control character, a backslash or a bidirectional formatting
  character, a database name with `=` or one that starts with `postgresql://`
  or `postgres://`, the role names `public`, `none` and `pg_*`, and the
  databases `postgres`, `template0` and `template1` are refused when the plan
  is built, so no name can start a `psql` meta-command or reach another
  database.
- `verify_server_version` refuses a server below the shared PostgreSQL floor,
  `registry_platform_activation::MINIMUM_SERVER_VERSION_NUM`.
- `sql` holds the statement builders and the identifier and literal quoting.
- `execute` and `execute_recording` run a plan against a server as an
  administrator, and `verify_logins` opens a session as each product role.
  They open network connections. `admin_config` and `admin_config_with_transport`
  accept only a `postgres://` or `postgresql://` URL naming one TCP host. By
  default (`DatabaseTransport::VerifiedTls`) every connection uses TLS verified
  against `caBundleRef` or the platform roots and checks the hostname. The URL accepts
  `sslmode=require` and `sslmode=verify-full`. Under `DatabaseTransport::LoopbackPlaintext`, connections use
  plaintext to a numeric loopback address or `localhost` resolving only to
  loopback addresses, with `sslmode` omitted or `disable`, and dial the checked
  addresses directly. `DatabaseTransport::PrivateNetworkPlaintext` is refused
  for execution. In `Mode::Converge` the server version is checked before the
  first statement, and an existing role, database, schema or extension in
  another shape is refused and never altered: a role with other attributes,
  a default for `role`, `search_path` or `session_authorization`, or a
  membership the plan did not grant, a template database, a PostGIS installed
  outside the plan's schema or without the bbox membership.
  `Mode::ReconcileAccess` restores planned schema access on existing objects,
  including a missing permitted bbox grant. Use it with an administrator
  that can manage those grants and revokes.
  `Mode::CreateOnly` also checks the server floor and runs the create
  statements directly, so an existing role or database causes a collision.
  `execute_recording` keeps the outcomes of the statements that ran before a
  failure. A session that cannot open in the new database after the
  server-scope statements ran is reported as `database-connect-failed`, with
  those statements listed.

Product passwords enter through `RoleCredential`, whose `Debug` prints the name.
The executable text of a role statement carries a SCRAM-SHA-256 verifier
computed in the client, never the password. No API in this crate prints,
formats or logs a secret.

## Function databases

`rstack service provision` takes the exported bundle's `manifest.json` via
`--manifest`. Repeat `--provided <name>` for each declared `postgres` connection
to provision. [`FunctionPlan`](src/functions.rs) uses `postgres_names` to derive
one database (`db_<stem>`) and login role (`rw_<stem>`) per connection. Both
carry the PostgreSQL comment `registry-functions:<serviceId>/<connection>`.
The administrator owns the database. The function role owns tables it creates.

- **Offline**. `--print-sql` uses `render_function_script` to print a fresh
  setup script for `psql`. At each `\password` prompt, use the matching
  connection password. Add `--format json` for the planned database names
  and printable SQL instead. In either format, `--credential-directory <DIR>`
  creates missing owner-only `connection-<name>` files. Existing files
  are never overwritten. Without the directory, print mode writes no files.
- **Connected**. Supply `--admin-url-file` or `--admin-url-env`. For selected
  connections, point `--credential-directory` at existing credentials.
  [`execute_functions`](src/execute/functions.rs) requires verified TLS and
  PostgreSQL 17 or later. It checks credentials and inspects all selected
  roles and databases before changing any of them. A marker collision stops
  the entire run before any changes. With no `--provided`, it
  only lists retained databases for this service.

### Execution order

Connections run in name order. The first seven steps use the administrator's
server session. The last uses a session in the target database.

| Step | Effect |
| --- | --- |
| `role.function` | Create the login with its password and marker atomically, or report `present`. A new role has `NOINHERIT` and a connection limit of 20. |
| `role.password` | Only for a present role, set the password from the credential on every run. |
| `database.create` | Create the database with connections disabled, or report `present`. |
| `database.mark` | Write the database comment. |
| `database.revoke-public` | Revoke all database privileges from `PUBLIC`. |
| `database.grant-connect` | Grant the function role `CONNECT`. |
| `database.allow-connections` | Enable connections. |
| `schema.public` | Revoke `CREATE` on schema `public` from `PUBLIC` and grant the role `USAGE, CREATE` there. |

The executor then connects as the function role and checks `current_user`.
Reruns preserve the role's connection limit and inheritance setting. A database
without a comment can resume at `database.mark` only if connections are disabled,
it is not a template and the administrator can act as its owner.

### Reading the report and recovering

The connected command prints each connection's step outcomes, database
and role. `--format json` returns `PlatformCliFunctionDatabaseProvisionReport`
with `databases`, `retained` and `diagnostics`. Check `status` for success.
`executed: true` means execution began. It stays false for print mode, listing
and preflight refusals. A partial run includes the failing connection and
omits later ones. Steps show `created`, `present` or `applied` when confirmed.
`not-run` covers offline plans, failed steps and steps still pending. An
unconfirmed step may already have taken effect.

Codes below share the prefix `platform.provision.`. Correct the cause and
rerun the connected command after a failure.

| Exit and JSON status | Code | Operator action |
| --- | --- | --- |
| 0 `complete` | `database-retained` | Warning on standard error and in JSON. Back up the named database. Removing or renaming a connection leaves the database and role in place and moves no data. |
| 1 `domain-refusal` | `role-collision`, `database-collision` | Check ownership and provenance. Only for a verified restore with a lost marker, apply the diagnostic's `COMMENT ON ROLE` or `COMMENT ON DATABASE` as administrator. |
| 1 | `role-attributes-differ`, `role-settings-differ`, `role-membership-differs` | Check for a disabled login, elevated privileges, memberships or defaults for `role`, `search_path` or `session_authorization`. Correct the role as administrator. |
| 1 | `database-owner-differs`, `database-is-template` | Verify the target is an ordinary database and run as an administrator who can act as its owner. |
| 1 | `statement-needs-privilege`, `unsupported-postgres` | Check the named step's privilege and server version. Creating both objects needs `CREATEROLE` and `CREATEDB`. |
| 1 | `admin-ca-invalid` | Supply readable PEM roots with `--ca-file` or correct the system trust store. |
| 2 `usage-error` | `manifest-invalid`, `connection-unknown` | Check the exported manifest and each selected name and connection kind. |
| 2 | `credential-invalid` | Check the directory and file ownership, permissions and contents as described below. |
| 2 | `admin-url-invalid` | Check the URL source. Omit `sslmode` or use `require` or `verify-full`. |
| 3 `operational-failure` | `admin-connect-failed`, `database-connect-failed` | Check the endpoint, credentials and certificate. For the target database, check that `pg_hba.conf` and connection limits allow a second administrator session. |
| 3 | `statement-failed`, `effect-unconfirmed` | Check the server log for a failed statement. Rerun provision to resolve an uncertain outcome. |
| 1 or 3 | `role-login-failed` | Check the server log, password changes and TLS login rules. Connection exhaustion (`53300`) or no SQLSTATE gives exit 3. Other login refusals give exit 1. |

Direct callers of `execute_functions` also get `transport-unsupported` for
plaintext, even when listing.

For `credential-invalid`, use a regular owner-only file readable by the
provisioner. Its JSON object must contain exactly `user` (the derived role)
and `password` (43 to 128 ASCII letters, digits, underscores or hyphens).
To create missing files, repeat the selection with `--print-sql` and a
writable `--credential-directory`. If creation stops partway, keep the files
already reported on standard error and retry.

## Features

- `cli` adds the shared `provision` command (`cli::run_provision`): its clap
  arguments, the runner and the report. A product supplies a loader that turns
  its runtime file into a `ProvisionInput`. The runner reads role and database
  names and passwords from the two product URLs, opens a connection only
  outside `--print-sql`, and never prints a password, a verifier or a URL.
  [`cli::run_function_provision`](src/cli/functions.rs) handles the separate
  service command with a host-supplied manifest reader and credential writer.
- `schema` renders the product report's JSON Schema from its Rust type.
- `test-support` adds `test_support`, a verified-TLS superuser session and the
  two `PROVISION_TEST_DATABASE_*` variables, for the provision tests of the
  products that use this crate, and `Mode::Fresh`, which skips the probes.
  Only their dev-dependencies enable it.
- `postgres-test` runs `tests/postgres.rs` against a disposable server. Its
  header names the three variables it needs.

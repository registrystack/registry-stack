// SPDX-License-Identifier: Apache-2.0
//! Statement builders. Every builder returns text and runs nothing. The text
//! of each statement is the text `rstack dev` provisions with.

use crate::plan::SchemaLayout;

/// Lets a role holding CREATEROLE use the roles it creates. PostgreSQL 16 and
/// later grant such a creator only ADMIN on them, which is not enough for
/// `CREATE SCHEMA ... AUTHORIZATION` or `CREATE DATABASE ... OWNER`.
pub const CREATEROLE_SELF_GRANT: &str = "set,inherit";

pub fn quote_identifier(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

/// A string literal. A backslash makes it an escape string, so the text means
/// the same whatever `standard_conforming_strings` is set to.
pub fn quote_literal(value: &str) -> String {
    let escaped = value.replace('\'', "''");
    if value.contains('\\') {
        format!("E'{}'", escaped.replace('\\', "\\\\"))
    } else {
        format!("'{escaped}'")
    }
}

/// `verifier` is a SCRAM-SHA-256 verifier, never a password.
pub fn create_role_sql(role: &str, verifier: &str) -> String {
    format!(
        "CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD {}",
        quote_identifier(role),
        quote_literal(verifier)
    )
}

/// The login role without its `PASSWORD` clause, for the printed script.
pub(crate) fn create_role_printable_sql(role: &str) -> String {
    format!(
        "CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS",
        quote_identifier(role)
    )
}

/// Send creation and marking in one batch. Only the printable form omits
/// the SCRAM verifier and leaves the password to the administrator.
pub fn create_function_role_sql(role: &str, marker: &str, verifier: Option<&str>) -> String {
    let mut sql = format!("{} CONNECTION LIMIT 20", create_role_printable_sql(role));
    if let Some(verifier) = verifier {
        sql.push_str(&format!(" PASSWORD {}", quote_literal(verifier)));
    }
    sql.push_str(&format!(
        ";\nCOMMENT ON ROLE {} IS {}",
        quote_identifier(role),
        quote_literal(marker)
    ));
    sql
}

/// For an existing, verified function role. Never print the returned SQL.
pub fn alter_role_password_sql(role: &str, verifier: &str) -> String {
    format!(
        "ALTER ROLE {} PASSWORD {}",
        quote_identifier(role),
        quote_literal(verifier)
    )
}

pub fn create_nologin_role_sql(role: &str) -> String {
    format!(
        "CREATE ROLE {} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS",
        quote_identifier(role)
    )
}

/// Create a derived policy role without granting the CREATEROLE creator
/// `SET` or `INHERIT` on it, then grant `SET`-only membership to
/// `set_grantee`. Restores `createrole_self_grant` immediately after role
/// creation.
pub fn create_policy_role_sql(
    kind: &str,
    profile_id: &str,
    role: &str,
    set_grantee: &str,
) -> String {
    let role_quoted = quote_identifier(role);
    format!(
        "-- policy role: {kind}:{profile_id} -> {role}\n\
         SET createrole_self_grant = '';\n\
         CREATE ROLE {role_quoted} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;\n\
         SET createrole_self_grant = {};\n\
         {}",
        quote_literal(CREATEROLE_SELF_GRANT),
        grant_policy_role_sql(role, set_grantee),
    )
}

/// `SET`-only membership of a derived policy role for `set_grantee`.
pub(crate) fn grant_policy_role_sql(role: &str, set_grantee: &str) -> String {
    format!(
        "GRANT {} TO {} WITH INHERIT FALSE, SET TRUE, ADMIN FALSE",
        quote_identifier(role),
        quote_identifier(set_grantee)
    )
}

/// `USAGE` for the derived policy roles on the schema PostGIS lives in. A
/// request runs PostGIS functions as its policy role. The caller has checked
/// that `schema` is a plain lower-case identifier.
pub(crate) fn policy_roles_postgis_sql(schema: &str, policy_roles: &[String]) -> String {
    let roles = policy_roles
        .iter()
        .map(|role| quote_identifier(role))
        .collect::<Vec<_>>()
        .join(", ");
    format!("GRANT USAGE ON SCHEMA {schema} TO {roles}")
}

/// Drops a retired policy role after taking back its `USAGE` on `schemas`,
/// which their owner granted and no activation can revoke. In one transaction,
/// because `DROP ROLE` refuses a role the active package still uses, and that
/// role must then keep its `USAGE`.
pub fn drop_policy_role_sql(role: &str, schemas: &[String]) -> String {
    let role = quote_identifier(role);
    if schemas.is_empty() {
        return format!("DROP ROLE {role};");
    }
    let schemas = schemas
        .iter()
        .map(|schema| quote_identifier(schema))
        .collect::<Vec<_>>()
        .join(", ");
    format!("BEGIN; REVOKE USAGE ON SCHEMA {schemas} FROM {role}; DROP ROLE {role}; COMMIT;")
}

pub fn create_database_sql(database: &str) -> String {
    format!(
        "CREATE DATABASE {} WITH ALLOW_CONNECTIONS false",
        quote_identifier(database)
    )
}

pub fn mark_database_sql(database: &str, marker: &str) -> String {
    format!(
        "COMMENT ON DATABASE {} IS {}",
        quote_identifier(database),
        quote_literal(marker)
    )
}

pub fn revoke_public_sql(database: &str) -> String {
    format!(
        "REVOKE ALL ON DATABASE {} FROM PUBLIC",
        quote_identifier(database)
    )
}

pub fn grant_connect_sql(database: &str, roles: &[&str]) -> String {
    let roles = roles
        .iter()
        .map(|role| quote_identifier(role))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "GRANT CONNECT ON DATABASE {} TO {roles}",
        quote_identifier(database)
    )
}

pub fn grant_create_sql(database: &str, migration: &str) -> String {
    format!(
        "GRANT CREATE ON DATABASE {} TO {}",
        quote_identifier(database),
        quote_identifier(migration)
    )
}

pub fn allow_connections_sql(database: &str) -> String {
    format!(
        "ALTER DATABASE {} ALLOW_CONNECTIONS true",
        quote_identifier(database)
    )
}

/// The three statements that close a new database to PUBLIC, open it to the
/// run's roles and then let it accept connections, in that order.
pub fn database_access_sql(database: &str, migration: &str, runtime: &str) -> String {
    format!(
        "{}; {}; {}",
        revoke_public_sql(database),
        grant_connect_sql(database, &distinct_roles(migration, runtime)),
        allow_connections_sql(database),
    )
}

pub fn btree_gist_sql() -> &'static str {
    "CREATE EXTENSION btree_gist"
}

pub fn owned_schema_sql(schema: &str, owner: &str) -> String {
    let schema = quote_identifier(schema);
    let owner = quote_identifier(owner);
    let revoke = revoke_schema_public_sql(&schema);
    format!("CREATE SCHEMA {schema} AUTHORIZATION {owner}; {revoke}")
}

/// Builds a revoke for an already quoted or validated schema identifier.
pub(crate) fn revoke_schema_public_sql(schema: &str) -> String {
    format!("REVOKE ALL ON SCHEMA {schema} FROM PUBLIC")
}

/// `public` is closed to PUBLIC's CREATE. The migration role gets USAGE and
/// CREATE, and the runtime role USAGE, directly from the administrator that
/// owns the schema, so that PUBLIC's default USAGE is not what lets the
/// runtime role resolve the product's tables. Running it again restores both.
pub fn public_schema_sql(migration: &str, runtime: &str) -> String {
    let mut sql = format!(
        "REVOKE CREATE ON SCHEMA public FROM PUBLIC; \
         GRANT USAGE, CREATE ON SCHEMA public TO {}",
        quote_identifier(migration)
    );
    if runtime != migration {
        sql.push_str(&format!(
            "; GRANT USAGE ON SCHEMA public TO {}",
            quote_identifier(runtime)
        ));
    }
    sql
}

/// Everything that runs inside the database apart from PostGIS: the one batch
/// `rstack dev` configures a fresh database with. `CreatedByApply` has none.
pub fn database_setup_sql(
    migration: &str,
    runtime: &str,
    layout: &SchemaLayout,
    btree_gist: bool,
) -> String {
    match layout {
        SchemaLayout::Owned(schemas) => {
            let schemas = schemas
                .iter()
                .map(|schema| owned_schema_sql(schema, migration))
                .collect::<Vec<_>>()
                .join("; ");
            if btree_gist {
                format!("{}; {schemas}", btree_gist_sql())
            } else {
                schemas
            }
        }
        SchemaLayout::PublicForMigration => public_schema_sql(migration, runtime),
        SchemaLayout::CreatedByApply => String::new(),
    }
}

/// Administrator-run PostGIS setup: the extension in its own schema, usable by
/// both roles, and the bbox role the migration role may SET. The bbox role
/// itself is created earlier. `schema` is written unquoted, so the caller
/// checks it is a plain lower-case identifier.
pub fn postgis_prerequisites_sql(
    schema: &str,
    migration: &str,
    runtime: &str,
    bbox_role: &str,
) -> String {
    let revoke = revoke_schema_public_sql(schema);
    let grants = postgis_grants_sql(schema, migration, runtime, bbox_role);
    format!(
        "CREATE SCHEMA IF NOT EXISTS {schema};\n\
         {revoke};\n\
         CREATE EXTENSION IF NOT EXISTS postgis WITH SCHEMA {schema};\n\
         {grants}"
    )
}

/// Restores the grants on an existing PostGIS installation. The caller has
/// checked that `schema` is a plain lower-case identifier.
pub(crate) fn postgis_grants_sql(
    schema: &str,
    migration: &str,
    runtime: &str,
    bbox_role: &str,
) -> String {
    let roles = distinct_roles(migration, runtime)
        .iter()
        .map(|role| quote_identifier(role))
        .collect::<Vec<_>>()
        .join(", ");
    let migration = quote_identifier(migration);
    let bbox = quote_identifier(bbox_role);
    format!(
        "GRANT USAGE ON SCHEMA {schema} TO {roles};\n\
         GRANT {bbox} TO {migration} WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;\n\
         GRANT USAGE ON SCHEMA {schema} TO {bbox};"
    )
}

/// Single-role mode names one role once.
fn distinct_roles<'a>(migration: &'a str, runtime: &'a str) -> Vec<&'a str> {
    if migration == runtime {
        vec![migration]
    } else {
        vec![migration, runtime]
    }
}

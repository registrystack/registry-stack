// SPDX-License-Identifier: Apache-2.0
//! PostgreSQL provisioning for provided service connections.

use std::collections::BTreeSet;

use registry_platform_config::service_compiler::postgres_names;

use crate::{
    plan::{append_database_statements, append_script, script_header, statement},
    sql, Needs, Probe, Scope, Statement,
};

/// One declared PostgreSQL connection. The administrator owns its database.
/// The role step is printable. A connecting caller supplies the verifier to
/// the same role builder only after checking the catalog markers.
#[derive(Debug)]
pub struct FunctionPlan {
    pub database: String,
    pub role: String,
    pub marker: String,
    pub statements: Vec<Statement>,
}

impl FunctionPlan {
    pub(crate) const PASSWORD: &'static str = "role.password";
    /// The connection part of the service store's PostgreSQL names. No
    /// author can declare it, so it never collides with a connection.
    pub const STORE: &'static str = "_store";

    pub fn new(service: &str, connection: &str) -> Self {
        let (database, role) = postgres_names(service, connection);
        let marker = format!("registry-functions:{service}/{connection}");
        let create = sql::create_function_role_sql(&role, &marker, None);
        // psql sends each command separately. Keep the role and its marker
        // atomic, then leave the transaction before CREATE DATABASE.
        let mut login = statement(
            "role.function",
            Scope::Server,
            Needs::CreateRole,
            format!("BEGIN;\n{create};\nCOMMIT"),
            Some(Probe::Role {
                name: role.clone(),
                login: true,
                member_of: BTreeSet::new(),
                derived_policy_role_prefixes: None,
                policy_role: None,
            }),
        );
        login.password_for = Some(role.clone());
        let mut statements = vec![login];
        append_database_statements(&mut statements, &database, &[&role], None, Some(&marker));
        statements.push(statement(
            "schema.public",
            Scope::Database,
            Needs::DatabaseOwner,
            sql::public_schema_sql(&role, &role),
            None,
        ));
        Self {
            database,
            role,
            marker,
            statements,
        }
    }

    /// Where a diagnostic about this selection points.
    pub(crate) fn path(connection: &str) -> String {
        if connection == Self::STORE {
            "/store".to_owned()
        } else {
            format!("/connections/{connection}")
        }
    }

    /// The deployment's credential file for this selection.
    pub(crate) fn credential_file(connection: &str) -> String {
        if connection == Self::STORE {
            "service-store".to_owned()
        } else {
            format!("connection-{connection}")
        }
    }

    /// An existing role needs a separate rotation after the presence check.
    /// The printable form uses the same psql prompt as a fresh script.
    pub(crate) fn include_password_step(&mut self) {
        self.statements.insert(
            1,
            statement(
                Self::PASSWORD,
                Scope::Server,
                Needs::CreateRole,
                format!("\\password {}", sql::quote_identifier(&self.role)),
                None,
            ),
        );
    }
}

/// Render one password-free psql script for the selected manifest connections.
pub fn render_function_script(service: &str, connections: &[&str]) -> String {
    let mut script = script_header("functions");
    for connection in connections.iter().copied().collect::<BTreeSet<_>>() {
        let plan = FunctionPlan::new(service, connection);
        append_script(&mut script, &plan.database, &plan.statements);
    }
    script
}

#[cfg(test)]
mod tests {
    use crate::{render_function_script, sql, FunctionPlan, Needs, Scope};

    #[test]
    fn printed_function_script_prompts_after_marking_and_opens_only_the_named_database() {
        let script = render_function_script("review-service", &["ledger"]);
        let role = r#""rw_review_service_ledger_cc39a497693bce77""#;
        let database = r#""db_review_service_ledger_cc39a497693bce77""#;
        let marker = "'registry-functions:review-service/ledger'";
        assert_eq!(
            script,
            format!(
                "-- provision script, product functions. Nothing was run.\n\
                 -- For a server where these objects do not exist yet. Review, then run with psql as an\n\
                 -- administrator that has CREATEROLE and CREATEDB. It stops at the first error.\n\
                 \\set ON_ERROR_STOP on\n\
                 SET createrole_self_grant = 'set,inherit';\n\
                 BEGIN;\n\
                 CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS CONNECTION LIMIT 20;\n\
                 COMMENT ON ROLE {role} IS {marker};\n\
                 COMMIT;\n\
                 \\password {role}\n\
                 CREATE DATABASE {database} WITH ALLOW_CONNECTIONS false;\n\
                 COMMENT ON DATABASE {database} IS {marker};\n\
                 REVOKE ALL ON DATABASE {database} FROM PUBLIC;\n\
                 GRANT CONNECT ON DATABASE {database} TO {role};\n\
                 ALTER DATABASE {database} ALLOW_CONNECTIONS true;\n\
                 \\connect {database}\n\
                 REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT USAGE, CREATE ON SCHEMA public TO {role};\n"
            )
        );
    }

    #[test]
    fn printed_function_script_sets_up_each_session_once_in_connection_order() {
        let header = render_function_script("service", &[]);
        assert!(header.ends_with("\\set ON_ERROR_STOP on\n"));
        let first = render_function_script("service", &["records"]);
        let second = render_function_script("service", &["reports"]);
        assert_eq!(
            render_function_script("service", &["reports", "records", "reports"]),
            first + second.strip_prefix(&header).unwrap()
        );
    }

    #[test]
    fn function_markers_are_quoted_as_literals_in_both_comments() {
        let script = render_function_script("author's", &["a\\b"]);
        assert_eq!(
            script
                .matches(" IS E'registry-functions:author''s/a\\\\b';")
                .count(),
            2
        );
    }

    #[test]
    fn function_role_creation_and_rotation_quote_their_arguments() {
        let role = "role\"name";
        let marker = "registry-functions:author's/a";
        let placeholder = "test'placeholder";
        assert_eq!(
            sql::create_function_role_sql(role, marker, Some(placeholder)),
            "CREATE ROLE \"role\"\"name\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS CONNECTION LIMIT 20 PASSWORD 'test''placeholder';\n\
             COMMENT ON ROLE \"role\"\"name\" IS 'registry-functions:author''s/a'"
        );
        assert_eq!(
            sql::alter_role_password_sql(role, placeholder),
            "ALTER ROLE \"role\"\"name\" PASSWORD 'test''placeholder'"
        );
    }

    #[test]
    fn function_steps_keep_the_database_with_the_administrator() {
        let plan = FunctionPlan::new("service", "records");
        let steps: Vec<_> = plan
            .statements
            .iter()
            .map(|s| (s.step, s.scope, s.needs))
            .collect();
        assert_eq!(
            steps,
            [
                ("role.function", Scope::Server, Needs::CreateRole),
                ("database.create", Scope::Server, Needs::CreateDb),
                ("database.mark", Scope::Server, Needs::DatabaseOwner),
                (
                    "database.revoke-public",
                    Scope::Server,
                    Needs::DatabaseOwner
                ),
                (
                    "database.grant-connect",
                    Scope::Server,
                    Needs::DatabaseOwner
                ),
                (
                    "database.allow-connections",
                    Scope::Server,
                    Needs::DatabaseOwner
                ),
                ("schema.public", Scope::Database, Needs::DatabaseOwner),
            ]
        );
    }
}

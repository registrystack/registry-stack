// SPDX-License-Identifier: Apache-2.0
//! The two PostgreSQL logins a product deployment documents, for its database tests.
//!
//! A statement can work for the migration login and fail for the runtime login, which holds only
//! the privileges an apply grants it. A test that serves as the migration login or as a
//! superuser cannot see that. A product's shared fixture therefore opens its database here and
//! gives the runtime code `runtime_url`.

use tokio_postgres::{Client, NoTls};
use url::Url;
use uuid::Uuid;

/// One isolated schema with a separate login for the migration and for the runtime.
///
/// Neither login is a superuser. The migration login owns the schema. The runtime login holds no
/// privilege until the product's own apply grants it, so a grant that is missing there fails the
/// test that needs it.
#[derive(Clone)]
pub struct SplitLogins {
    pub schema: String,
    /// The login that owns the schema and applies packages.
    pub migration_role: String,
    pub migration_url: String,
    /// The login the service connects as.
    pub runtime_role: String,
    pub runtime_url: String,
    /// The test administrator, in the same schema. For seeding and for reading results only:
    /// runtime code that connects with it proves nothing about grants.
    pub admin_url: String,
}

impl SplitLogins {
    /// Creates the schema and both logins on the disposable server `base` names. `base` must
    /// name a superuser. The schema's name starts with `prefix`.
    ///
    /// # Panics
    ///
    /// When `base` is no PostgreSQL URL or its server refuses the statements.
    pub async fn create(base: &str, prefix: &str) -> Self {
        let id = Uuid::new_v4().simple().to_string();
        let schema = format!("{prefix}_{id}");
        let migration_role = format!("test_migration_{id}");
        let runtime_role = format!("test_runtime_{id}");
        // Generate each disposable credential on the server. Neither the administrator's
        // query text nor its bind parameters contain passwords. The helper belongs only
        // to this session and uses PostgreSQL's own SCRAM password storage.
        let admin = connect(base).await;
        admin
            .batch_execute(
                "CREATE FUNCTION pg_temp.make_login(role_name text) RETURNS text
                 LANGUAGE plpgsql SET password_encryption = 'scram-sha-256' AS $$
                 DECLARE secret text := gen_random_uuid()::text;
                 BEGIN
                     EXECUTE format('CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE',
                                    role_name, secret);
                     RETURN secret;
                 END $$",
            )
            .await
            .expect("install the session-local login fixture");
        let credentials = admin
            .query_one(
                "SELECT pg_temp.make_login($1), pg_temp.make_login($2)",
                &[&migration_role, &runtime_role],
            )
            .await
            .expect("create two restricted logins");
        admin
            .batch_execute(&format!(
                "CREATE SCHEMA {schema} AUTHORIZATION {migration_role}"
            ))
            .await
            .expect("the migration login owns the schema");
        Self {
            migration_url: scoped_url(base, Some((&migration_role, credentials.get(0))), &schema),
            runtime_url: scoped_url(base, Some((&runtime_role, credentials.get(1))), &schema),
            admin_url: scoped_url(base, None, &schema),
            schema,
            migration_role,
            runtime_role,
        }
    }

    /// Connects as the test administrator, in this schema.
    ///
    /// # Panics
    ///
    /// When the server refuses the connection.
    pub async fn connect_admin(&self) -> Client {
        connect(&self.admin_url).await
    }
}

async fn connect(url: &str) -> Client {
    let (client, connection) = tokio_postgres::connect(url, NoTls)
        .await
        .expect("connect the test database");
    tokio::spawn(async move {
        // The server ends the connection when a test drops its database.
        let _ = connection.await;
    });
    client
}

/// `base` with another login, when one is named, and `schema` as its search path.
fn scoped_url(base: &str, login: Option<(&str, &str)>, schema: &str) -> String {
    let mut url = Url::parse(base).expect("the test database URL");
    if let Some((user, password)) = login {
        url.set_username(user)
            .and_then(|()| url.set_password(Some(password)))
            .expect("the test database URL names a host");
    }
    // PostgreSQL URLs write a space as %20: they do not read a form's `+`.
    let query = match url.query() {
        Some(query) => format!("{query}&options=-csearch_path%3D{schema}"),
        None => format!("options=-csearch_path%3D{schema}"),
    };
    url.set_query(Some(&query));
    url.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scoped_url_changes_the_login_and_the_search_path_only() {
        let base = "postgresql://admin:secret@localhost:5432/test?sslmode=disable";
        assert_eq!(
            scoped_url(base, Some(("runtime", "other")), "one"),
            "postgresql://runtime:other@localhost:5432/test?sslmode=disable&options=-csearch_path%3Done"
        );
        assert_eq!(
            scoped_url("postgresql://admin@localhost/test", None, "one"),
            "postgresql://admin@localhost/test?options=-csearch_path%3Done"
        );
    }
}

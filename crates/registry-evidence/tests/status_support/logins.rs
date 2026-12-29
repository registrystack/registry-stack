// SPDX-License-Identifier: Apache-2.0

//! The migration and the runtime login of one test, as `evidencectl
//! provision` sets them up: the migration login may create schemas, the
//! runtime login only connect. So a privilege the migration does not grant the
//! runtime fails the test that needs it.

use uuid::Uuid;

/// One login of the test server.
#[derive(Clone)]
pub struct Login {
    pub role: String,
    pub password: String,
}

impl Login {
    /// `administrator_url` with this login in place of its own.
    #[allow(dead_code)]
    pub fn url(&self, administrator_url: &str) -> String {
        let mut url = url::Url::parse(administrator_url).expect("the test database URL");
        url.set_username(&self.role)
            .and_then(|()| url.set_password(Some(&self.password)))
            .expect("the test database URL names a host");
        url.into()
    }
}

/// Creates the migration and the runtime login, in this order, for the
/// database `admin` is connected to.
pub async fn split_logins(admin: &tokio_postgres::Client) -> (Login, Login) {
    let suffix = Uuid::new_v4().simple().to_string();
    let password = Uuid::new_v4().simple().to_string();
    let login = |kind: &str| Login {
        role: format!("evidence_{kind}_{suffix}"),
        password: password.clone(),
    };
    let (migration, runtime) = (login("migration"), login("runtime"));
    let database: String = admin
        .query_one("SELECT current_database()::text", &[])
        .await
        .expect("read the test database name")
        .get(0);
    // Tests share a database, and two grants on it at once conflict.
    admin
        .batch_execute(&format!(
            "BEGIN; \
             SELECT pg_advisory_xact_lock(hashtext('evidence status test logins')); \
             CREATE ROLE \"{migration}\" LOGIN PASSWORD '{password}'; \
             CREATE ROLE \"{runtime}\" LOGIN PASSWORD '{password}'; \
             GRANT CONNECT, CREATE ON DATABASE \"{database}\" TO \"{migration}\"; \
             GRANT CONNECT ON DATABASE \"{database}\" TO \"{runtime}\"; \
             COMMIT",
            migration = migration.role,
            runtime = runtime.role,
        ))
        .await
        .expect("create the two logins");
    (migration, runtime)
}

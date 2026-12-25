// SPDX-License-Identifier: Apache-2.0
//! A database of its own, for a test that changes what a whole database shares.
//! It is on the server of the disposable database in `COORDINATOR_TEST_DATABASE_URL`.

pub struct OwnDatabase {
    pub url: String,
    name: String,
    server: tokio_postgres::Client,
}

pub async fn connect(url: &str) -> tokio_postgres::Client {
    let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls)
        .await
        .expect("disposable PostgreSQL");
    // A test may drop the database or stop the server of this connection.
    tokio::spawn(async move {
        let _ = connection.await;
    });
    client
}

impl OwnDatabase {
    pub async fn create() -> Self {
        let shared = std::env::var("COORDINATOR_TEST_DATABASE_URL")
            .expect("COORDINATOR_TEST_DATABASE_URL names a disposable PostgreSQL 17+ database");
        let name = format!("coordinator_{}", uuid::Uuid::new_v4().simple());
        let server = connect(&shared).await;
        server
            .batch_execute(&format!("CREATE DATABASE {name}"))
            .await
            .unwrap();
        let mut url = url::Url::parse(&shared).unwrap();
        url.set_path(&name);
        Self {
            url: url.into(),
            name,
            server,
        }
    }

    pub async fn drop(self) {
        self.server
            .batch_execute(&format!("DROP DATABASE {} WITH (FORCE)", self.name))
            .await
            .unwrap();
    }
}

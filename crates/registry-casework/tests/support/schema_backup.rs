// SPDX-License-Identifier: Apache-2.0
//! Restore a test's Casework schema to an earlier point, as a database
//! restore from a backup does.

use tokio_postgres::Client;
use uuid::Uuid;

/// Every table of the connection's schema, copied to a second schema.
pub struct SchemaBackup {
    schema: String,
    tables: Vec<String>,
}

impl SchemaBackup {
    pub async fn take(database: &Client) -> Self {
        let schema = format!("backup_{}", Uuid::new_v4().simple());
        let tables = database
            .query(
                "SELECT quote_ident(tablename) FROM pg_tables WHERE schemaname=current_schema()",
                &[],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.get::<_, String>(0))
            .collect::<Vec<_>>();
        let mut copy = format!("CREATE SCHEMA {schema};");
        for table in &tables {
            copy.push_str(&format!("CREATE TABLE {schema}.{table} AS TABLE {table};"));
        }
        database.batch_execute(&copy).await.unwrap();
        Self { schema, tables }
    }

    /// Return every table to its content at the backup, then drop the copy.
    pub async fn restore(self, database: &Client) {
        let mut restore = format!(
            "BEGIN; SET LOCAL session_replication_role=replica; TRUNCATE {};",
            self.tables.join(",")
        );
        for table in &self.tables {
            restore.push_str(&format!(
                "INSERT INTO {table} OVERRIDING SYSTEM VALUE SELECT * FROM {}.{table};",
                self.schema
            ));
        }
        restore.push_str(&format!("COMMIT; DROP SCHEMA {} CASCADE;", self.schema));
        database.batch_execute(&restore).await.unwrap();
    }
}

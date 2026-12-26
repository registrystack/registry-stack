// SPDX-License-Identifier: Apache-2.0

use registry_flow::{Database, Error};
use serde_json::json;
use uuid::Uuid;

#[tokio::test]
async fn admission_and_outbox_commit_together() {
    let url = std::env::var("FLOW_TEST_DATABASE_URL").expect("dedicated PostgreSQL 17 database");
    let db = Database::local(&url).await.unwrap();
    db.migrate().await.unwrap();
    let test = Uuid::new_v4().to_string();
    let first = db
        .admit(&test, "quote", "clerk", "one", json!({"level":3}))
        .await
        .unwrap();
    assert_eq!(db.pending().await.unwrap().len(), 1);
    assert_eq!(
        db.admit(&test, "quote", "clerk", "one", json!({"level":3}))
            .await
            .unwrap(),
        first
    );
    assert!(matches!(
        db.admit(&test, "quote", "clerk", "one", json!({"level":4}))
            .await,
        Err(Error::Conflict)
    ));
}

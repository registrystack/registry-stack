// SPDX-License-Identifier: Apache-2.0

//! A disposable, independent Flow connection. These tests never access product stores.
use chrono::{TimeDelta, Utc};
use registry_flow_delivery::{
    handoff::{Handoff, MIGRATION},
    Failure, Mode,
};
use uuid::Uuid;

#[tokio::test]
async fn recover_same_attempt_with_original_clock_and_distinct_operation_keys() {
    let base = std::env::var("FLOW_DELIVERY_TEST_DATABASE_URL")
        .expect("supply a disposable loopback PostgreSQL URL");
    let config = registry_platform_postgres::loopback_postgres_connection(
        base.parse().unwrap(),
        &registry_platform_config::resolve_database_host,
    )
    .unwrap();
    let schema = format!("handoff_{}", Uuid::new_v4().simple());
    let connect = || async {
        let (db, driver) = config.connect(tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(async move {
            let _ = driver.await;
        });
        db.batch_execute(&format!("SET search_path = {schema}"))
            .await
            .unwrap();
        db
    };
    let db = connect().await;
    db.batch_execute(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    db.batch_execute(MIGRATION).await.unwrap();
    let binding = registry_platform_config::sha256_uri(b"application-1");
    let key = registry_platform_config::sha256_uri(b"reserve");
    let second_key = registry_platform_config::sha256_uri(b"upload");
    let one = Handoff::new(&db);
    let at = Utc::now();
    let ttl = TimeDelta::minutes(1);
    assert!(matches!(
        one.attempt(&key, &binding, Mode::Lookup, ttl).await,
        Err(Failure::Unknown)
    ));
    let time = one.attempt(&key, &binding, Mode::First, ttl).await.unwrap();
    assert!(time.check(at - TimeDelta::seconds(1)).is_err());
    let other = connect().await;
    let two = Handoff::new(&other);
    let accepted = serde_json::json!({"requestId":"original"});
    one.record(&key, &binding, &accepted).await.unwrap();
    let recovered: Option<serde_json::Value> = two.receipt(&key, &binding).await.unwrap();
    assert_eq!(recovered.as_ref(), Some(&accepted));
    two.record(&key, &binding, &accepted).await.unwrap();
    assert!(two
        .record(&key, &binding, &serde_json::json!({"requestId":"other"}))
        .await
        .is_err());
    assert!(two
        .receipt::<serde_json::Value>(&key, &second_key)
        .await
        .is_err());
    assert!(matches!(
        two.attempt(&key, &second_key, Mode::Repeat, ttl).await,
        Err(Failure::Binding)
    ));
    assert!(matches!(
        two.attempt(&key, &binding, Mode::First, ttl).await,
        Err(Failure::UnsafeRepeat)
    ));
    assert!(matches!(
        two.attempt(&key, &binding, Mode::Repeat, ttl * 2).await,
        Err(Failure::Binding)
    ));
    let replay = two
        .attempt(&key, &binding, Mode::Repeat, ttl)
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(replay).unwrap(),
        serde_json::to_value(time).unwrap()
    );
    assert!(two
        .attempt(&second_key, &binding, Mode::First, ttl)
        .await
        .is_ok());
    let count: i64 = db
        .query_one("SELECT COUNT(*) FROM flow_delivery_attempts", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 2);
    let short = registry_platform_config::sha256_uri(b"expired");
    one.attempt(&short, &binding, Mode::First, TimeDelta::milliseconds(500))
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(550)).await;
    assert!(matches!(
        two.attempt(&short, &binding, Mode::Repeat, TimeDelta::milliseconds(500))
            .await,
        Err(Failure::Expired)
    ));
    db.batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
}

// SPDX-License-Identifier: Apache-2.0

//! A disposable, independent Flow connection. These tests never access product stores.
use chrono::{TimeDelta, Utc};
use registry_flow_delivery::{
    handoff::{Handoff, MIGRATION, RETENTION, SPENT, TERMINAL, UPLOAD},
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
    db.batch_execute(
        "CREATE TABLE flow_runs (run_id int PRIMARY KEY, state text, reason text, ended_at timestamptz);
         CREATE TABLE flow_effects (operation_key TEXT UNIQUE NOT NULL, request JSONB NOT NULL,
            run_id int REFERENCES flow_runs, recovery_until timestamptz,
            occurrence_id text);
         INSERT INTO flow_runs VALUES (1,'running',NULL,NULL), (2,'running',NULL,NULL), (3,'completed',NULL,clock_timestamp())",
    )
    .await
    .unwrap();
    db.batch_execute(RETENTION).await.unwrap();
    let binding = registry_platform_config::sha256_uri(b"application-1");
    let key = registry_platform_config::sha256_uri(b"reserve");
    let second_key = registry_platform_config::sha256_uri(b"upload");
    let one = Handoff::new(&db);
    let parent = registry_platform_config::sha256_uri(b"storage");
    let separate = registry_platform_config::sha256_uri(b"different effect");
    assert!(one.attach(&parent, &[&key]).await.is_err());
    db.execute(
        "INSERT INTO flow_effects VALUES ($1, '{\"step\":\"store\"}', 1), ($2, '{\"step\":\"other\"}', 2)",
        &[&parent, &separate],
    )
    .await
    .unwrap();
    one.attach(&parent, &[&key, &second_key]).await.unwrap();
    one.attach(&parent, &[&key, &second_key]).await.unwrap();
    assert!(one.attach(&separate, &[&key]).await.is_err());
    // Existing terminal runs, active runs and late insertions after a
    // worker restart must observe the same staging lifetime.
    db.batch_execute(
        "INSERT INTO flow_effects VALUES ('old','[1]',3);
         INSERT INTO flow_delivery_children VALUES ('past','old'), ('late','old');
         INSERT INTO flow_delivery_content VALUES ('past','bound','{}','bytes',NULL)",
    )
    .await
    .unwrap();
    db.batch_execute(UPLOAD).await.unwrap();
    db.batch_execute(TERMINAL).await.unwrap();
    // An attempt whose request was erased before this migration.
    db.batch_execute(
        "INSERT INTO flow_delivery_attempts(operation_key,binding,budget_ms,receipt)
         VALUES ('erased before','bound',1,'null')",
    )
    .await
    .unwrap();
    db.batch_execute(SPENT).await.unwrap();
    assert_eq!(kept_binding(&db, "erased before").await, "");
    db.batch_execute("DELETE FROM flow_delivery_attempts WHERE operation_key='erased before'")
        .await
        .unwrap();
    assert!(db
        .query_one(
            "SELECT content IS NULL AND cleared_at IS NOT NULL FROM flow_delivery_content
         WHERE operation_key='past'",
            &[]
        )
        .await
        .unwrap()
        .get::<_, bool>(0));
    assert_eq!(
        db.execute(
            "INSERT INTO flow_delivery_content VALUES ('late','bound','{}','bytes',NULL)",
            &[]
        )
        .await
        .unwrap(),
        0
    );
    let unused = registry_platform_config::sha256_uri(b"not selected");
    one.attach(&separate, &[&unused]).await.unwrap();
    db.execute(
        "INSERT INTO flow_delivery_content VALUES ($1,'bound','{}','bytes',NULL)",
        &[&unused],
    )
    .await
    .unwrap();
    // A recoverable interruption is not a terminal decision. Reconciliation
    // may still need the exact original bytes.
    db.batch_execute(
        "UPDATE flow_runs SET state='blocked',reason='authority-denied' WHERE run_id=2",
    )
    .await
    .unwrap();
    assert!(db
        .query_one(
            "SELECT content IS NOT NULL FROM flow_delivery_content
        WHERE operation_key=$1",
            &[&unused]
        )
        .await
        .unwrap()
        .get::<_, bool>(0));
    db.batch_execute(
        "UPDATE flow_runs SET state='cancelled',reason='delivery-unknown',
        ended_at=clock_timestamp() WHERE run_id=2",
    )
    .await
    .unwrap();
    assert!(db
        .query_one(
            "SELECT content IS NULL AND cleared_at IS NOT NULL FROM flow_delivery_content
        WHERE operation_key=$1",
            &[&unused]
        )
        .await
        .unwrap()
        .get::<_, bool>(0));
    db.batch_execute(
        "INSERT INTO flow_runs VALUES (4,'running');
         INSERT INTO flow_effects VALUES ('inactive','[1]',4);
         INSERT INTO flow_delivery_children VALUES ('revoked','inactive');
         INSERT INTO flow_delivery_content VALUES ('revoked','bound','{}','bytes',NULL);
         UPDATE flow_runs SET state='blocked',reason='delivered-access-inactive' WHERE run_id=4",
    )
    .await
    .unwrap();
    assert!(db
        .query_one(
            "SELECT content IS NULL AND cleared_at IS NOT NULL FROM flow_delivery_content
        WHERE operation_key='revoked'",
            &[]
        )
        .await
        .unwrap()
        .get::<_, bool>(0));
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
    // The first try never left, and its time is over. The worker sets the end
    // of the time again for the next request, and the journal follows it.
    let budget = TimeDelta::milliseconds(500);
    one.attach(&separate, &[&short]).await.unwrap();
    let (ledger, effect) = (&db, &separate);
    let hand = |at: &'static str| async move {
        ledger
            .execute(
                "UPDATE flow_effects SET recovery_until=clock_timestamp()+$2::text::interval
                 WHERE operation_key=$1",
                &[effect, &at],
            )
            .await
            .unwrap();
    };
    hand("450 milliseconds").await;
    assert!(matches!(
        two.attempt(&short, &binding, Mode::Repeat, budget).await,
        Err(Failure::Expired)
    ));
    db.execute(
        "UPDATE flow_effects SET recovery_until=NULL,occurrence_id=$2 WHERE operation_key=$1",
        &[&separate, &"store"],
    )
    .await
    .unwrap();
    assert!(matches!(
        two.attempt(&short, &binding, Mode::Repeat, budget).await,
        Err(Failure::Expired)
    ));
    hand("450 milliseconds").await;
    two.attempt(&short, &binding, Mode::Repeat, budget)
        .await
        .unwrap();
    hand("0").await;
    assert!(matches!(
        two.attempt(&short, &binding, Mode::Repeat, budget).await,
        Err(Failure::Expired)
    ));
    // The worker's time can be shorter or longer than the budget. A longer one
    // does not make the request wait, and leaves it no more than the budget.
    for time in ["450 milliseconds", "1 hour"] {
        hand(time).await;
        let window = two
            .attempt(&short, &binding, Mode::Repeat, budget)
            .await
            .unwrap();
        assert!(matches!(
            window.check(Utc::now() + budget),
            Err(Failure::Expired)
        ));
        hand("0").await;
        assert!(matches!(
            two.attempt(&short, &binding, Mode::Repeat, budget).await,
            Err(Failure::Expired)
        ));
    }
    // The worker retires the original effect in the same transaction as
    // the run. Only its children may lose their private payloads.
    let render = registry_platform_config::sha256_uri(b"abandoned PDF");
    one.attach(&parent, &[&render]).await.unwrap();
    db.execute(
        "INSERT INTO flow_delivery_content(operation_key,binding,reference,content)
         VALUES ($1,$2,'{}',$3)",
        &[&render, &binding, &b"%PDF-fixture".as_slice()],
    )
    .await
    .unwrap();
    one.record(&short, &binding, &accepted).await.unwrap();
    db.execute(
        "UPDATE flow_effects SET request='{}' WHERE operation_key=$1",
        &[&parent],
    )
    .await
    .unwrap();
    assert!(two.attach(&parent, &[&key]).await.is_err());
    // The digest of a message covers its address. A reader of this table could
    // use it to test guesses, so it goes with the request. The spent key stays.
    assert_eq!(kept_binding(&db, &short).await, binding);
    for erased in [&key, &second_key] {
        assert_eq!(kept_binding(&db, erased).await, "");
        for mode in [Mode::First, Mode::Repeat, Mode::Lookup] {
            assert!(matches!(
                two.attempt(erased, &binding, mode, ttl).await,
                Err(Failure::Expired)
            ));
        }
        assert!(matches!(
            two.receipt::<serde_json::Value>(erased, &binding).await,
            Err(Failure::Expired)
        ));
        assert!(two.record(erased, &binding, &accepted).await.is_err());
    }
    // Only a retired attempt can lose its digest.
    assert!(db
        .execute(
            "UPDATE flow_delivery_attempts SET binding='' WHERE operation_key=$1",
            &[&short],
        )
        .await
        .is_err());
    assert_eq!(
        two.receipt::<serde_json::Value>(&short, &binding)
            .await
            .unwrap(),
        Some(accepted)
    );
    assert!(other
        .query_one(
            "SELECT content IS NULL AND cleared_at IS NOT NULL FROM flow_delivery_content
         WHERE operation_key=$1",
            &[&render],
        )
        .await
        .unwrap()
        .get::<_, bool>(0));
    db.batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
}

async fn kept_binding(db: &tokio_postgres::Client, key: &str) -> String {
    db.query_one(
        "SELECT binding FROM flow_delivery_attempts WHERE operation_key=$1",
        &[&key],
    )
    .await
    .unwrap()
    .get(0)
}

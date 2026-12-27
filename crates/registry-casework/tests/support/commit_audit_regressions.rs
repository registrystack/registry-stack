//! PostgreSQL commit uncertainty and caller cancellation preserve audit pairing.
use super::maintenance_audit_regressions::{clock_project, due_clock, expired_review};
use super::*;

#[path = "commit_fate.rs"]
mod commit_fate;

async fn claim(
    service: &CaseworkService,
    task: Uuid,
    key: &str,
) -> Result<ReviewTask, ReviewRuntimeError> {
    service
        .claim_review_task(
            &actor("a", CaseworkActsAs::Staff),
            task,
            None,
            "human-source-token",
            1,
            key,
        )
        .await
}
async fn task_revision(f: &Fixture, task: Uuid) -> i64 {
    f.db.query_one(
        "SELECT revision FROM casework_review_tasks WHERE task_id=$1",
        &[&task],
    )
    .await
    .unwrap()
    .get(0)
}
async fn entries_after(f: &Fixture, written: usize, count: usize) -> Vec<Value> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let entries = f.audit.entries()[written..].to_vec();
        if entries.len() >= count {
            return entries;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "committed operation left no audit response"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}
fn claim_pair(entries: &[Value], committed: bool) {
    assert_eq!(entries.len(), 2, "{entries:#?}");
    assert_eq!(entries[0]["phase"], "request");
    assert_eq!(entries[1]["phase"], "response");
    assert_eq!(entries[1]["correlation"], entries[0]["correlation"]);
    assert_eq!(entries[1]["record"]["event"], "casework.task-claimed");
    if committed {
        assert!(entries[1]["record"].get("outcome").is_none());
    } else {
        assert_eq!(
            entries[1]["record"],
            json!({"event":"casework.task-claimed","outcome":"unfinished"})
        );
    }
}
async fn scoped_connection(f: &Fixture) -> tokio_postgres::Client {
    let schema: String =
        f.db.query_one("SELECT current_schema()", &[])
            .await
            .unwrap()
            .get(0);
    let base = std::env::var("CASEWORK_REVIEW_TEST_DATABASE_URL").unwrap();
    let separator = if base.contains('?') { '&' } else { '?' };
    let scoped = format!("{base}{separator}options=-csearch_path%3D{schema}");
    let (db, connection) = tokio_postgres::connect(&scoped, NoTls).await.unwrap();
    tokio::spawn(async move { connection.await.unwrap() });
    db
}
/// The lock every commit that updates `table` waits for, held by the
/// fixture's own session until `abort_during_commit` releases it.
async fn hold_commits(f: &Fixture, table: &str) -> i64 {
    let key = i64::from_be_bytes(Uuid::new_v4().as_bytes()[..8].try_into().unwrap());
    f.db.query_one("SELECT pg_advisory_lock($1)", &[&key])
        .await
        .unwrap();
    f.db.batch_execute(&format!("CREATE FUNCTION wait_at_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock({key}); RETURN NULL; END $$; CREATE CONSTRAINT TRIGGER wait_at_commit AFTER UPDATE ON {table} DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION wait_at_commit();")).await.unwrap();
    key
}
async fn abort_during_commit<T: std::fmt::Debug>(
    f: &Fixture,
    held: i64,
    task: tokio::task::JoinHandle<T>,
) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let committing: i64 = f.db.query_one("SELECT count(*) FROM pg_stat_activity WHERE query='COMMIT' AND pg_backend_pid()=ANY(pg_blocking_pids(pid))", &[]).await.unwrap().get(0);
        if committing > 0 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "operation never reached the held COMMIT"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    task.abort();
    assert!(task
        .await
        .expect_err("caller was canceled mid-COMMIT")
        .is_cancelled());
    // The commit is still undecided when the settling task first reads it back.
    loop {
        let read_back: i64 = f.db.query_one("SELECT count(*) FROM pg_stat_activity r WHERE r.query LIKE 'SELECT pg_xact_status(%' AND r.query_start>(SELECT max(c.query_start) FROM pg_stat_activity c WHERE c.query='COMMIT' AND pg_backend_pid()=ANY(pg_blocking_pids(c.pid)))", &[]).await.unwrap().get(0);
        if read_back > 0 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the canceled COMMIT was never read back"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let released: bool =
        f.db.query_one("SELECT pg_advisory_unlock($1)", &[&held])
            .await
            .unwrap()
            .get(0);
    assert!(released);
}
#[tokio::test]
async fn a_claim_whose_commit_acknowledgment_is_lost_is_read_back_as_committed() {
    let f = Fixture::new(project_value(false, false)).await;
    let request = f.create("claim-lost-ack").await;
    let task = f.task(request.request_id).await;
    let written = f.audit.entries().len();
    f.audit.lose_next_commit_acknowledgment();
    let claimed = claim(&f.service, task, "claim-lost-ack").await.unwrap();
    assert_eq!(claimed.revision, 2);
    assert_eq!(task_revision(&f, task).await, 2);
    claim_pair(&f.audit.entries()[written..], true);
}
/// Every claim holds a connection when it commits, so a read-back that kept
/// it would find none left and answer a committed claim as unfinished.
#[tokio::test]
async fn as_many_unacknowledged_claims_as_pool_connections_are_all_read_back() {
    let f = Fixture::new(project_value(false, false)).await;
    let connections = DatabasePoolConfig::effective_maximum_connections(None);
    let mut tasks = Vec::new();
    for index in 0..connections {
        let request = f.create(&format!("lost-ack-{index}")).await;
        tasks.push(f.task(request.request_id).await);
    }
    let written = f.audit.entries().len();
    f.db.batch_execute("BEGIN; LOCK TABLE casework_review_tasks IN EXCLUSIVE MODE")
        .await
        .unwrap();
    f.audit.lose_next_commit_acknowledgments(connections);
    let claims = futures::future::join_all(tasks.iter().map(|task| {
        let service = &f.service;
        async move { claim(service, *task, &format!("lost-ack-{task}")).await }
    }));
    let release = async {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            let waiting: i64 = f.db.query_one("SELECT count(DISTINCT pid) FROM pg_locks WHERE relation='casework_review_tasks'::regclass AND NOT granted", &[]).await.unwrap().get(0);
            if usize::try_from(waiting).unwrap() == connections {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "only {waiting} of {connections} claims hold a connection"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        f.db.batch_execute("COMMIT").await.unwrap();
    };
    let (claims, ()) = tokio::join!(claims, release);
    for claimed in claims {
        assert_eq!(claimed.unwrap().revision, 2);
    }
    let entries = f.audit.entries()[written..].to_vec();
    for phase in ["request", "response"] {
        let of_phase = entries.iter().filter(|entry| entry["phase"] == phase);
        assert_eq!(of_phase.count(), connections);
    }
    assert!(entries
        .iter()
        .all(|entry| entry["record"].get("outcome").is_none()));
}
/// A committed status counts only with the event row the claim wrote. After
/// a failover to a standby that never received the `COMMIT`, the promoted
/// server can report the reused transaction id committed; deleting the event
/// row before the read-back stands in for that server.
#[tokio::test]
async fn a_claim_whose_event_row_is_missing_at_read_back_is_unfinished() {
    let f = Fixture::new(project_value(false, false)).await;
    let request = f.create("claim-lost-event").await;
    let task = f.task(request.request_id).await;
    let written = f.audit.entries().len();
    f.audit.lose_next_commit_acknowledgment();
    f.audit
        .run_before_next_read_back("DELETE FROM casework_review_history WHERE kind='task-claimed'");
    assert!(claim(&f.service, task, "claim-lost-event").await.is_err());
    claim_pair(&f.audit.entries()[written..], false);
}
#[tokio::test]
async fn a_claim_refused_at_commit_is_read_back_as_not_committed() {
    let f = Fixture::new(project_value(false, false)).await;
    let request = f.create("claim-refused-commit").await;
    let task = f.task(request.request_id).await;
    f.db.batch_execute("CREATE FUNCTION refuse_at_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused at commit'; END $$; CREATE CONSTRAINT TRIGGER refuse_at_commit AFTER UPDATE ON casework_review_tasks DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION refuse_at_commit();").await.unwrap();
    let written = f.audit.entries().len();
    assert!(matches!(
        claim(&f.service, task, "claim-refused-commit").await,
        Err(ReviewRuntimeError::Store(StoreError::Postgres(_)))
    ));
    assert_eq!(task_revision(&f, task).await, 1);
    claim_pair(&f.audit.entries()[written..], false);
}
#[tokio::test]
async fn a_claim_dropped_inside_its_transaction_writes_one_unfinished_response() {
    let f = Fixture::new(project_value(false, false)).await;
    let request = f.create("claim-dropped-transaction").await;
    let task = f.task(request.request_id).await;
    let written = f.audit.entries().len();
    let mut locker = scoped_connection(&f).await;
    let lock = locker.transaction().await.unwrap();
    lock.execute(
        "SELECT 1 FROM casework_review_requests WHERE request_id=$1 FOR UPDATE",
        &[&request.request_id],
    )
    .await
    .unwrap();
    let locker_pid: i32 = lock
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    let service = f.service.clone();
    let operation =
        tokio::spawn(async move { claim(&service, task, "claim-dropped-transaction").await });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let waiting: i64 =
            f.db.query_one(
                "SELECT count(*) FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid))",
                &[&locker_pid],
            )
            .await
            .unwrap()
            .get(0);
        if waiting > 0 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "claim never waited on request row"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    operation.abort();
    assert!(operation.await.unwrap_err().is_cancelled());
    lock.rollback().await.unwrap();
    let entries = entries_after(&f, written, 2).await;
    claim_pair(&entries, false);
    assert_eq!(task_revision(&f, task).await, 1);
    assert_eq!(f.audit.entries().len(), written + 2);
}
#[tokio::test]
async fn a_claim_canceled_during_its_commit_is_still_answered_by_the_committed_claim() {
    let f = Fixture::new(project_value(false, false)).await;
    let request = f.create("claim-canceled-commit").await;
    let task = f.task(request.request_id).await;
    let held = hold_commits(&f, "casework_review_tasks").await;
    let written = f.audit.entries().len();
    let service = f.service.clone();
    let operation =
        tokio::spawn(async move { claim(&service, task, "claim-canceled-commit").await });
    abort_during_commit(&f, held, operation).await;
    let entries = entries_after(&f, written, 2).await;
    claim_pair(&entries, true);
    assert_eq!(task_revision(&f, task).await, 2);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(f.audit.entries().len(), written + 2);
}
#[tokio::test]
async fn background_clock_canceled_during_commit_still_appends_committed_responses() {
    let f = Fixture::new(clock_project(false)).await;
    let (_, task) = due_clock(&f, "clock-canceled-commit").await;
    let held = hold_commits(&f, "casework_review_clock_occurrences").await;
    let written = f.audit.entries().len();
    let service = f.service.clone();
    let operation = tokio::spawn(async move { service.process_due_review_clocks(100).await });
    abort_during_commit(&f, held, operation).await;
    let entries = entries_after(&f, written, 3).await;
    assert_eq!(entries.len(), 3, "{entries:#?}");
    assert!(entries
        .iter()
        .all(|entry| entry["phase"] == "response" && entry["record"].get("outcome").is_none()));
    assert_eq!(f.audit.responses("review-clock-scheduled").len(), 1);
    assert_eq!(f.audit.responses("review-clock-reminder").len(), 1);
    assert_eq!(f.audit.responses("review-clock-step-applied").len(), 1);
    let row =
        f.db.query_one(
            "SELECT queue_id FROM casework_review_tasks WHERE task_id=$1",
            &[&task],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "north");
    assert_eq!(f.service.process_due_review_clocks(100).await.unwrap(), 0);
    assert_eq!(f.audit.entries().len(), written + 3);
}
/// Retention erases rows and writes none of its own, so a commit whose caller
/// was canceled has no stored event to confirm it: its response is appended
/// unfinished, though the erasure itself took effect.
#[tokio::test]
async fn background_retention_canceled_during_commit_appends_an_unfinished_response() {
    let f = Fixture::new(project_value(false, false)).await;
    let (request, _) = expired_review(&f, "retention-canceled-commit").await;
    let held = hold_commits(&f, "casework_review_requests").await;
    let written = f.audit.entries().len();
    let service = f.service.clone();
    let operation = tokio::spawn(async move { service.erase_expired_reviews().await });
    abort_during_commit(&f, held, operation).await;
    let entries = entries_after(&f, written, 1).await;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["phase"], "response");
    assert_eq!(
        entries[0]["record"]["event"],
        "casework.review-retention-erased"
    );
    assert_eq!(entries[0]["record"]["outcome"], "unfinished");
    let context: Value =
        f.db.query_one(
            "SELECT context FROM casework_review_requests WHERE request_id=$1",
            &[&request],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(context, json!({}));
    assert_eq!(f.service.erase_expired_reviews().await.unwrap(), 0);
    assert_eq!(f.audit.entries().len(), written + 1);
}
#[tokio::test]
async fn a_database_failure_names_the_violated_constraint_without_row_data() {
    let f = Fixture::new(project_value(false, false)).await;
    let violation =
        f.db.execute(
            "INSERT INTO casework_schema_migrations(version,applied_at) VALUES(200,now())",
            &[],
        )
        .await
        .unwrap_err();
    assert!(violation
        .as_db_error()
        .and_then(|error| error.detail())
        .is_some_and(|detail| detail.contains("(version)=(200)")));
    assert_eq!(
        StoreError::Postgres(violation).to_string(),
        "the Casework database operation failed (constraint casework_schema_migrations_pkey)"
    );
}

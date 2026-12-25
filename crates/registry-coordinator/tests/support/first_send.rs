// SPDX-License-Identifier: Apache-2.0
//! A step in doubt goes out again only as the caller of its first send, only
//! from the database that marked it, and only while the product keeps the key.
use super::*;
use own_database::OwnDatabase;
use registry_coordinator::store::ExpectedRetry;
use registry_platform_testing::CapturedDiagnosticLogs;
use sent_record::{replace_sent_record, sent_record};

const ONE: Option<[u8; 32]> = Some([0xa1; 32]);
const OTHER: Option<[u8; 32]> = Some([0xb2; 32]);

fn lost() -> CallOutcome {
    CallOutcome::UncertainRetryable {
        code: "transport-uncertain".into(),
        retry_after: None,
    }
}

fn rate_limited() -> CallOutcome {
    CallOutcome::Retryable {
        code: "rate-limited".into(),
        retry_after: None,
    }
}

async fn client(h: &Harness) -> tokio_postgres::Client {
    own_database::connect(&h.url).await
}

/// The rows of `control` in a table that was made again, as after a dump was
/// loaded.
const LOADED_AGAIN: &str = "ALTER TABLE {schema}.control RENAME TO control_before;
    CREATE TABLE {schema}.control (LIKE {schema}.control_before INCLUDING ALL);
    INSERT INTO {schema}.control SELECT * FROM {schema}.control_before;
    DROP TABLE {schema}.control_before;";

async fn record_of(h: &Harness, run: Uuid) -> Option<Value> {
    sent_record(&client(h).await, &h.namespace, run, "message").await
}

/// A run whose message went out once as `caller` with this outcome.
async fn sent_once(
    caller: Option<[u8; 32]>,
    outcomes: Vec<CallOutcome>,
) -> (Harness, Uuid, Arc<ReadyFirst>, Worker) {
    sent_once_in(harness().await, caller, outcomes).await
}

async fn sent_once_in(
    h: Harness,
    caller: Option<[u8; 32]>,
    outcomes: Vec<CallOutcome>,
) -> (Harness, Uuid, Arc<ReadyFirst>, Worker) {
    let (h, run) = before_a_message_in(h).await;
    let adapters = Arc::new(ReadyFirst {
        caller: Mutex::new(caller),
        ..ReadyFirst::new(&h, outcomes)
    });
    let worker = Worker::new(h.store.clone(), adapters.clone());
    assert!(worker.tick().await.unwrap());
    assert_eq!(adapters.sent(), 1);
    (h, run, adapters, worker)
}

/// The step is held under this code, still in doubt, and nothing went out.
async fn assert_held(h: &Harness, run: Uuid, adapters: &ReadyFirst, code: &str) {
    assert_eq!(adapters.sent(), 1, "{code}");
    let status = h.store.status(run).await.unwrap();
    assert_eq!(status.state, "attention", "{code}");
    assert_eq!(status.failure_code.as_deref(), Some(code));
    assert!(status.uncertain, "{code}");
}

#[tokio::test]
async fn a_step_in_doubt_goes_again_only_as_the_caller_of_its_first_send() {
    for (first, then, goes) in [
        (ONE, ONE, true),
        (ONE, OTHER, false),
        (ONE, None, false),
        (None, None, true),
        (None, ONE, true),
    ] {
        let (h, run, adapters, worker) = sent_once(first, vec![lost(), lost()]).await;
        let before = record_of(&h, run).await.unwrap();
        *adapters.caller.lock().unwrap() = then;
        h.sql(DUE_AGAIN).await;
        assert!(worker.tick().await.unwrap());
        if goes {
            assert_eq!(adapters.sent(), 2, "{first:?} {then:?}");
        } else {
            assert_held(&h, run, &adapters, "caller-changed").await;
        }
        assert_eq!(record_of(&h, run).await.unwrap(), before);
    }
}

/// A refused send had no effect, so the present caller takes its place.
#[tokio::test]
async fn a_refused_send_binds_nobody() {
    let (h, run, adapters, worker) = sent_once(ONE, vec![rate_limited(), lost()]).await;
    let first = record_of(&h, run).await.unwrap();
    assert_eq!(first["caller"], hex::encode([0xa1; 32]));
    *adapters.caller.lock().unwrap() = OTHER;
    h.sql(DUE_AGAIN).await;
    assert!(worker.tick().await.unwrap());
    assert_eq!(adapters.sent(), 2);
    let second = record_of(&h, run).await.unwrap();
    assert_eq!(second["caller"], hex::encode([0xb2; 32]));
    assert_eq!(second["firstSentAt"], first["firstSentAt"]);
}

/// No repeat and no `retry-same` moves the time of the first send. The attempts
/// count from one again after a `retry-same`, and this time does not.
#[tokio::test]
async fn a_repeat_keeps_the_time_of_the_first_send() {
    let (h, run, adapters, worker) = sent_once(ONE, vec![lost(), uncertain(), uncertain()]).await;
    let first = record_of(&h, run).await.unwrap();
    h.sql(DUE_AGAIN).await;
    assert!(worker.tick().await.unwrap());
    h.store.retry_same(run, "binding-a").await.unwrap();
    assert!(worker.tick().await.unwrap());
    assert_eq!(adapters.sent(), 3);
    assert_eq!(record_of(&h, run).await.unwrap(), first);
}

#[tokio::test]
async fn a_step_in_doubt_does_not_go_again_after_a_day() {
    for (hours, goes) in [(23, true), (25, false)] {
        let (h, run, adapters, worker) = sent_once(ONE, vec![lost(), lost()]).await;
        let mut record = record_of(&h, run).await.unwrap();
        record["firstSentAt"] = json!(Utc::now() - Duration::hours(hours));
        replace_sent_record(&client(&h).await, &h.namespace, run, "message", &record).await;
        h.sql(DUE_AGAIN).await;
        assert!(worker.tick().await.unwrap());
        if goes {
            assert_eq!(adapters.sent(), 2);
        } else {
            assert_held(&h, run, &adapters, "repeat-too-late").await;
        }
    }
}

/// `retry-same` for the message as an operator inspected it.
async fn retry(h: &Harness, run: Uuid, code: Option<&str>) -> Result<(), String> {
    let job = restored_current_job(h, run).await;
    let expected = ExpectedRetry {
        step: "message".into(),
        generation: job["generation"].as_i64().unwrap(),
        code: code.map(str::to_owned),
    };
    let looked = attested_reason(CoordinatorReasonCode::ReceiverRecovered, "looked");
    let operator = actor("operator", true);
    h.store
        .retry_same_owned_if(run, "binding-a", &operator, &looked, Some(&expected))
        .await
        .map_err(|error| error.code.to_string())
}

/// A worker claimed the step and was killed before it marked the command.
const KILLED_BEFORE_THE_MARK: &str = "UPDATE {schema}.jobs SET state='leased',attempt=1,next_attempt_at=NULL,attempt_started_at=clock_timestamp()-interval '60 seconds',lease_expires_at=clock_timestamp()-interval '1 second',lease_token=gen_random_uuid() WHERE state='pending'";

/// Holds a message in doubt under this code, with `OTHER` signed in.
async fn held_under(code: &str) -> (Harness, Uuid, Arc<ReadyFirst>, Worker) {
    let (h, run, adapters, worker) = sent_once(ONE, vec![lost(), lost()]).await;
    match code {
        "caller-changed" => *adapters.caller.lock().unwrap() = OTHER,
        "database-changed" => h.sql(LOADED_AGAIN).await,
        "repeat-too-late" => {
            let mut record = record_of(&h, run).await.unwrap();
            record["firstSentAt"] = json!(Utc::now() - Duration::hours(25));
            replace_sent_record(&client(&h).await, &h.namespace, run, "message", &record).await;
        }
        "send-record-missing" => {
            h.sql("UPDATE {schema}.jobs SET sent=NULL WHERE step='message'")
                .await
        }
        "send-record-unreadable" => {
            h.sql("UPDATE {schema}.jobs SET sent='{}' WHERE step='message'")
                .await
        }
        _ => unreachable!(),
    }
    h.sql(DUE_AGAIN).await;
    assert!(worker.tick().await.unwrap());
    assert_held(&h, run, &adapters, code).await;
    (h, run, adapters, worker)
}

/// A person who looked at the receiver names the code. That is good for one
/// send, and the time of the first send stays.
#[tokio::test]
async fn a_held_command_goes_again_once_when_a_person_names_its_code() {
    for code in [
        "caller-changed",
        "database-changed",
        "repeat-too-late",
        "send-record-missing",
    ] {
        let (h, run, adapters, worker) = held_under(code).await;
        let before = record_of(&h, run).await;
        let sealed = restored_current_job(&h, run).await["sent"].clone();
        for wrong in [None, Some("lease-lapsed"), Some("send-record-unreadable")] {
            let answer = retry(&h, run, wrong).await;
            assert_eq!(answer, Err("retry-refused".into()), "{code} {wrong:?}");
        }
        let unnamed = h.store.retry_same(run, "binding-a").await.unwrap_err();
        assert_eq!(unnamed.code, "retry-refused", "{code}");
        assert_eq!(restored_current_job(&h, run).await["sent"], sealed);

        retry(&h, run, Some(code)).await.unwrap();
        let named = record_of(&h, run).await.unwrap()["named"].clone();
        let generation = &restored_current_job(&h, run).await["generation"];
        assert_eq!(named, json!({"code": code, "generation": generation}));
        assert!(worker.tick().await.unwrap());
        assert_eq!(adapters.sent(), 2, "{code}");
        let after = record_of(&h, run).await.unwrap();
        assert!(after.get("named").is_none(), "{code}");
        let caller = adapters.caller.lock().unwrap().map(hex::encode);
        assert_eq!(after["caller"], json!(caller), "{code}");
        assert!(after["database"].is_string(), "{code}");
        if let Some(before) = before {
            let same = code != "database-changed";
            assert_eq!(after["database"] == before["database"], same, "{code}");
            assert_eq!(after["firstSentAt"], before["firstSentAt"], "{code}");
        } else {
            let admitted = h.store.status(run).await.unwrap().admitted_at;
            assert_eq!(after["firstSentAt"], json!(admitted));
        }

        // The answer was lost again. The name is used up.
        *adapters.caller.lock().unwrap() = Some([0xc3; 32]);
        h.sql(DUE_AGAIN).await;
        assert!(worker.tick().await.unwrap());
        assert_eq!(adapters.sent(), 2, "{code}");
        let status = h.store.status(run).await.unwrap();
        assert_eq!(status.failure_code.as_deref(), Some("caller-changed"));
    }
}

/// The hardest reason shows first, and the name of a softer one does not cover
/// it.
#[tokio::test]
async fn another_caller_is_named_before_another_database() {
    let (h, run, adapters, worker) = held_under("database-changed").await;
    *adapters.caller.lock().unwrap() = OTHER;
    retry(&h, run, Some("database-changed")).await.unwrap();
    assert!(worker.tick().await.unwrap());
    assert_held(&h, run, &adapters, "caller-changed").await;
    retry(&h, run, Some("caller-changed")).await.unwrap();
    assert!(worker.tick().await.unwrap());
    assert_eq!(adapters.sent(), 2);
}

/// A restore keeps the command back, also when a person names the right code,
/// and the refusal says why and what is left to do.
#[tokio::test]
async fn a_restore_refuses_the_named_retry_and_says_so() {
    let fixed = registry_coordinator::problem::ProblemCode::RetryRefused.detail();
    for hold in [true, false] {
        let (h, run, adapters, worker) = held_under("database-changed").await;
        let operator = actor("operator", true);
        if hold {
            let restore =
                attested_reason(CoordinatorReasonCode::DatabaseRestore, "restored-backup");
            h.store.set_restore_hold(&operator, &restore).await.unwrap();
        } else {
            // The hold is released, and this run still waits for its review.
            h.sql("UPDATE {schema}.runs SET restore_review_required=true")
                .await;
        }
        let before = restored_current_job(&h, run).await;
        let looked = attested_reason(CoordinatorReasonCode::ReceiverRecovered, "looked");
        for code in [Some("database-changed"), None] {
            let expected = ExpectedRetry {
                step: "message".into(),
                generation: before["generation"].as_i64().unwrap(),
                code: code.map(str::to_owned),
            };
            let refusal = h
                .store
                .retry_same_owned_if(run, "binding-a", &operator, &looked, Some(&expected))
                .await
                .unwrap_err();
            assert_eq!(refusal.code, "retry-refused", "{hold} {code:?}");
            for told in [refusal.message.as_str(), fixed] {
                for word in ["restore hold", "restore review", "reconcile"] {
                    assert!(told.contains(word), "{hold} {code:?}: {told}");
                }
            }
        }
        assert_eq!(restored_current_job(&h, run).await, before);
        assert!(!worker.tick().await.unwrap());
        assert_eq!(adapters.sent(), 1);
    }
}

/// What `doctor` says and what a start writes to the log.
async fn from_another_database(store: &Store) -> (Option<bool>, usize) {
    let logs = CapturedDiagnosticLogs::default();
    let captured = tracing::dispatcher::set_default(&logs.subscriber());
    store.warn_of_another_database().await.unwrap();
    drop(captured);
    let said = logs.text().matches("sent from another database").count();
    let doctor = store.doctor().await.unwrap();
    (doctor.last_send_from_another_database, said)
}

/// Only the newest saved send counts, and the next one ends the notice.
#[tokio::test]
async fn doctor_and_the_start_say_that_the_last_command_came_from_another_database() {
    let (h, _) = before_a_message().await;
    assert_eq!(from_another_database(&h.store).await, (Some(false), 0));

    // The answer was a definite refusal, so nothing is in doubt.
    let (h, run, adapters, worker) = sent_once(ONE, vec![rate_limited(), lost()]).await;
    assert_eq!(from_another_database(&h.store).await, (Some(false), 0));
    h.sql(LOADED_AGAIN).await;
    assert_eq!(from_another_database(&h.store).await, (Some(true), 1));
    h.sql(DUE_AGAIN).await;
    assert!(worker.tick().await.unwrap());
    assert_eq!(adapters.sent(), 2);
    assert_eq!(from_another_database(&h.store).await, (Some(false), 0));

    let mut record = record_of(&h, run).await.unwrap();
    record["version"] = json!(2);
    replace_sent_record(&client(&h).await, &h.namespace, run, "message", &record).await;
    assert_eq!(from_another_database(&h.store).await, (None, 0));
}

/// The check compares only what the loaded rows say. A command whose mark is
/// not in them goes out a second time, so the check never replaces the restore
/// hold.
#[tokio::test]
async fn a_command_whose_mark_the_backup_lacks_goes_out_again() {
    let (h, run, adapters, worker) = sent_once(ONE, vec![lost(), lost()]).await;
    h.sql(LOADED_AGAIN).await;
    h.sql("UPDATE {schema}.jobs SET uncertain=false,sent=NULL WHERE step='message'")
        .await;
    h.sql(DUE_AGAIN).await;
    assert!(worker.tick().await.unwrap());
    assert_eq!(adapters.sent(), 2);
    let status = h.store.status(run).await.unwrap();
    assert_ne!(status.failure_code.as_deref(), Some("database-changed"));
}

/// PostgreSQL does not say which database this is. Nothing goes out, the doubt
/// stays as it was, and the next attempt asks again.
#[tokio::test]
async fn a_database_that_cannot_be_read_stops_the_send_until_it_can() {
    const HIDDEN: &str =
        "ALTER FUNCTION pg_catalog.pg_control_system() RENAME TO pg_control_system_away";
    const BACK: &str =
        "ALTER FUNCTION pg_catalog.pg_control_system_away() RENAME TO pg_control_system";
    let own = OwnDatabase::create().await;
    let (h, run, adapters, worker) =
        sent_once_in(harness_in(own.url.clone()).await, ONE, vec![lost(), lost()]).await;
    let before = record_of(&h, run).await;
    h.sql(HIDDEN).await;
    h.sql(DUE_AGAIN).await;
    assert!(worker.tick().await.unwrap());
    assert_eq!(adapters.sent(), 1);
    let status = h.store.status(run).await.unwrap();
    assert_eq!(status.state, "running");
    assert_eq!(status.failure_code.as_deref(), Some("database-unread"));
    assert!(status.uncertain);
    assert_eq!(record_of(&h, run).await, before);
    assert_eq!(from_another_database(&h.store).await, (None, 0));

    h.sql(BACK).await;
    h.sql(DUE_AGAIN).await;
    assert!(worker.tick().await.unwrap());
    assert_eq!(adapters.sent(), 2);

    // The first send of a command stops in the same way, without any doubt.
    let (h, run) = before_a_message_in(harness_in(own.url.clone()).await).await;
    let adapters = Arc::new(ReadyFirst::new(&h, vec![lost()]));
    let worker = Worker::new(h.store.clone(), adapters.clone());
    h.sql(HIDDEN).await;
    assert!(worker.tick().await.unwrap());
    assert_eq!(adapters.sent(), 0);
    let status = h.store.status(run).await.unwrap();
    assert_eq!(status.state, "running");
    assert_eq!(status.failure_code.as_deref(), Some("database-unread"));
    assert!(!status.uncertain);
    drop((worker, h));
    own.drop().await;
}

/// A real dump, loaded into the database it came from.
#[tokio::test]
#[ignore = "test-restore.sh selects PostgreSQL tools of the server's version"]
async fn a_loaded_dump_holds_a_command_in_doubt() {
    let (h, run, adapters, worker) = sent_once(ONE, vec![lost(), lost()]).await;
    dump_and_load(&h, &[], "DROP SCHEMA {schema} CASCADE").await;
    assert_eq!(from_another_database(&h.store).await, (Some(true), 1));
    h.sql(DUE_AGAIN).await;
    assert!(worker.tick().await.unwrap());
    assert_held(&h, run, &adapters, "database-changed").await;
}

/// The rows alone, loaded into the same tables, look like the same database. A
/// command in doubt then goes out again, and only the restore hold stops that.
#[tokio::test]
#[ignore = "test-restore.sh selects PostgreSQL tools of the server's version"]
async fn a_dump_of_the_data_alone_looks_like_the_same_database() {
    const EMPTIED: &str = "DO $$ BEGIN EXECUTE (
        SELECT 'TRUNCATE ' || string_agg(format('%I.%I', schemaname, tablename), ',')
        FROM pg_catalog.pg_tables WHERE schemaname='{schema}'); END $$";
    let (h, _, adapters, worker) = sent_once(ONE, vec![lost(), lost()]).await;
    dump_and_load(&h, &["--data-only"], EMPTIED).await;
    assert_eq!(from_another_database(&h.store).await, (Some(false), 0));
    h.sql(DUE_AGAIN).await;
    assert!(worker.tick().await.unwrap());
    assert_eq!(adapters.sent(), 2);
}

/// Dump the schema, make room for it, and load it into the same database.
async fn dump_and_load(h: &Harness, selected: &[&str], make_room: &str) {
    let backup = h.project.path().join("backup.sql");
    let tool = |name: &str| std::env::var(name).expect("test-restore.sh names the tools");
    let dumped = postgres_tool::command(&tool("COORDINATOR_PG_DUMP"), &h.url)
        .args(["--no-password", "--no-owner", "--no-acl"])
        .args(selected)
        .args(["--schema", &h.namespace, "--file"])
        .arg(&backup)
        .output()
        .expect("start pg_dump");
    assert!(dumped.status.success(), "{dumped:?}");
    h.sql(make_room).await;
    let loaded = postgres_tool::command(&tool("COORDINATOR_PSQL"), &h.url)
        .args(["--no-password", "--no-psqlrc", "--set", "ON_ERROR_STOP=1"])
        .arg("--file")
        .arg(&backup)
        .output()
        .expect("start psql");
    assert!(loaded.status.success(), "{loaded:?}");
}

/// The same deployment on the database at `url`, with its command due again.
async fn moved_to(h: &Harness, url: &str, adapters: &Arc<ReadyFirst>) -> (Arc<Store>, Worker) {
    let store = Arc::new(Store::connect(url, &h.namespace).await.unwrap());
    let there = own_database::connect(url).await;
    let due = DUE_AGAIN.replace("{schema}", &h.namespace);
    there.batch_execute(&due).await.unwrap();
    let worker = Worker::new(store.clone(), adapters.clone());
    (store, worker)
}

/// `CREATE DATABASE ... TEMPLATE` keeps the object numbers of the tables, so
/// only the number of the database itself tells the copy from the original.
#[tokio::test]
async fn a_copy_inside_the_server_holds_a_command_in_doubt() {
    let own = OwnDatabase::create().await;
    let original = harness_in(own.url.clone()).await;
    let (h, run, adapters, worker) = sent_once_in(original, ONE, vec![lost()]).await;
    drop(worker);
    let mut url = url::Url::parse(&own.url).unwrap();
    let name = url.path().trim_start_matches('/').to_owned();
    let copy = format!("{name}_copy");
    url.set_path(&copy);
    let shared = std::env::var("COORDINATOR_TEST_DATABASE_URL").unwrap();
    let server = own_database::connect(&shared).await;
    // PostgreSQL copies only a database that nobody uses.
    for statement in [
        format!("ALTER DATABASE {name} ALLOW_CONNECTIONS false"),
        format!("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='{name}'"),
        format!("CREATE DATABASE {copy} TEMPLATE {name}"),
        // The service of this test looks into the original when it signs in.
        format!("ALTER DATABASE {name} ALLOW_CONNECTIONS true"),
    ] {
        server.batch_execute(&statement).await.unwrap();
    }

    let (store, worker) = moved_to(&h, url.as_str(), &adapters).await;
    assert_eq!(from_another_database(&store).await, (Some(true), 1));
    assert!(worker.tick().await.unwrap());
    assert_eq!(adapters.sent(), 1);
    let status = store.status(run).await.unwrap();
    assert_eq!(status.failure_code.as_deref(), Some("database-changed"));
    assert!(status.uncertain);

    drop((worker, store, h));
    let dropped = format!("DROP DATABASE {copy} WITH (FORCE)");
    server.batch_execute(&dropped).await.unwrap();
    own.drop().await;
}

/// A copy of the files that is started as it is looks like the same database.
/// A command in doubt goes out again, and only the restore hold stops that.
#[tokio::test]
#[ignore = "test-standby.sh starts a primary and the copy of its files"]
async fn a_plain_copy_of_the_files_looks_like_the_same_database() {
    let url = |name: &str| std::env::var(name).expect("test-standby.sh sets it");
    let primary = harness_in(url("COORDINATOR_TEST_PRIMARY_URL")).await;
    let (h, _, adapters, _) = sent_once_in(primary, ONE, vec![lost(), lost()]).await;
    // The container of the copy waits for this table before it takes the files.
    h.sql("CREATE TABLE public.copy_now ()").await;
    let copy = url("COORDINATOR_TEST_COPY_URL");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while tokio_postgres::connect(&copy, tokio_postgres::NoTls)
        .await
        .is_err()
    {
        assert!(std::time::Instant::now() < deadline, "the copy is late");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    let (store, worker) = moved_to(&h, &copy, &adapters).await;
    assert_eq!(from_another_database(&store).await, (Some(false), 0));
    assert!(worker.tick().await.unwrap());
    assert_eq!(adapters.sent(), 2);
}

/// A standby takes over while it still has data to write out. Its control file
/// names the old timeline then, and the position in its log the new one.
#[tokio::test]
#[ignore = "test-standby.sh starts a primary and a standby of its own"]
async fn a_promoted_standby_holds_a_command_in_doubt() {
    let url = |name: &str| std::env::var(name).expect("test-standby.sh sets it");
    let primary = harness_in(url("COORDINATOR_TEST_PRIMARY_URL")).await;
    let (h, run, adapters, worker) = sent_once_in(primary, ONE, vec![lost(), lost()]).await;
    h.sql(
        "CREATE TABLE {schema}.unwritten AS SELECT repeat('x',500) FROM generate_series(1,150000)",
    )
    .await;
    let from = client(&h).await;
    let end: String = from
        .query_one("SELECT pg_current_wal_lsn()::text", &[])
        .await
        .unwrap()
        .get(0);
    let standby_url = url("COORDINATOR_TEST_STANDBY_URL");
    let standby = own_database::connect(&standby_url).await;
    let caught_up = format!("SELECT pg_last_wal_replay_lsn()>='{end}'::pg_lsn");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !standby
        .query_one(&caught_up, &[])
        .await
        .unwrap()
        .get::<_, bool>(0)
    {
        assert!(std::time::Instant::now() < deadline, "the standby is late");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let promoted = standby.query_one("SELECT pg_promote()", &[]).await.unwrap();
    assert!(promoted.get::<_, bool>(0));

    let store = Arc::new(Store::connect(&standby_url, &h.namespace).await.unwrap());
    let on_the_standby = Worker::new(store.clone(), adapters.clone());
    let due = DUE_AGAIN.replace("{schema}", &h.namespace);
    standby.batch_execute(&due).await.unwrap();
    assert_eq!(from_another_database(&store).await, (Some(true), 1));
    assert!(on_the_standby.tick().await.unwrap());
    assert_eq!(adapters.sent(), 1);
    let status = store.status(run).await.unwrap();
    assert_eq!(status.state, "attention");
    assert_eq!(status.failure_code.as_deref(), Some("database-changed"));
    let control_file = standby
        .query_one("SELECT timeline_id FROM pg_control_checkpoint()", &[])
        .await
        .unwrap();
    assert_eq!(control_file.get::<_, i32>(0), 1, "the control file is late");

    // The old primary, had it stayed alone, repeats as always.
    h.sql(DUE_AGAIN).await;
    assert!(worker.tick().await.unwrap());
    assert_eq!(adapters.sent(), 2);
}

/// Naming a code allows a second effect. The next send removes the name from the
/// record, but the journal and the history keep who named what.
#[tokio::test]
async fn the_journal_and_the_history_keep_the_code_that_a_person_named() {
    let capture = RetentionAuditCapture::default();
    let (mut h, run, _, worker) = held_under("caller-changed").await;
    h.store = Arc::new(open_audited_store(&h, capture.clone()).await);
    let asked = |capture: &RetentionAuditCapture| {
        let mut asked: Vec<Value> = capture
            .entries()
            .into_iter()
            .map(|entry| entry.record)
            .filter(|record| record.get("actorRef").is_some())
            .collect();
        assert_eq!(asked.len(), 1);
        asked.remove(0)
    };

    retry(&h, run, Some("caller-changed")).await.unwrap();
    let named = asked(&capture);
    assert_eq!(named["action"], "retry-same");
    assert_eq!(named["namedCode"], "caller-changed");
    assert_eq!(named["reasonCode"], "receiver-recovered");
    assert_eq!(named["operatorReference"], "looked");
    assert!(worker.tick().await.unwrap());
    assert!(record_of(&h, run).await.unwrap().get("named").is_none());

    // The answer was lost again. The step ends its lease, and an ordinary retry
    // follows, without a name.
    h.sql(KILLED_BEFORE_THE_MARK).await;
    worker.tick().await.unwrap();
    capture.clear();
    retry(&h, run, None).await.unwrap();
    let plain = asked(&capture);
    assert_eq!(plain["action"], "retry-same");
    assert_eq!(plain["actorRef"], named["actorRef"]);
    assert!(plain.get("namedCode").is_none());

    // The journal never repeats a text that is not one of the fixed codes.
    capture.clear();
    retry(&h, run, Some("free text")).await.unwrap_err();
    assert!(asked(&capture).get("namedCode").is_none());

    let mut told = story::entries(&h.store, run).await;
    told.retain(|entry| entry.kind == "operator-action");
    let told: Vec<_> = told
        .iter()
        .map(|entry| (entry.result.as_deref(), entry.cause.as_deref()))
        .collect();
    let retried = Some("retry-same");
    assert_eq!(told, [(retried, Some("caller-changed")), (retried, None)]);
}

/// A person named the code for one retry, and that retry ended before it sent
/// anything. Whoever retries next did not look, so the step is held again.
#[tokio::test]
async fn a_named_code_ends_with_the_retry_that_it_was_named_for() {
    for code in [
        "caller-changed",
        "database-changed",
        "repeat-too-late",
        "send-record-missing",
    ] {
        for killed in [false, true] {
            let (h, run, adapters, worker) = held_under(code).await;
            retry(&h, run, Some(code)).await.unwrap();
            if killed {
                h.sql(KILLED_BEFORE_THE_MARK).await;
            } else {
                *adapters.not_ready.lock().unwrap() = Some(CallOutcome::Refused {
                    code: "credential-refused".into(),
                });
            }
            worker.tick().await.unwrap();
            let ended = if killed {
                "lease-lapsed"
            } else {
                "credential-refused"
            };
            assert_held(&h, run, &adapters, ended).await;

            // Another caller again. The two softer codes would not cover it.
            if matches!(code, "caller-changed" | "send-record-missing") {
                *adapters.caller.lock().unwrap() = Some([0xc3; 32]);
            }
            h.store.retry_same(run, "binding-a").await.unwrap();
            assert!(worker.tick().await.unwrap());
            assert_held(&h, run, &adapters, code).await;

            retry(&h, run, Some(code)).await.unwrap();
            assert!(worker.tick().await.unwrap());
            assert_eq!(adapters.sent(), 2, "{code} {killed}");
        }
    }
}

/// The mark of the named send was saved, but it came too late to send. So the
/// record is again what it was, and the name ends with that retry.
#[tokio::test]
async fn a_slow_mark_uses_up_no_name() {
    for code in ["caller-changed", "repeat-too-late", "send-record-missing"] {
        let (h, run, adapters, worker) = held_under(code).await;
        retry(&h, run, Some(code)).await.unwrap();
        let named = record_of(&h, run).await;
        h.sql(SLOW_MARK).await;
        assert!(worker.tick().await.unwrap());
        assert_held(&h, run, &adapters, "attempt-timeout").await;
        assert_eq!(record_of(&h, run).await, named, "{code}");

        h.sql("DROP TRIGGER slow_mark ON {schema}.jobs").await;
        h.store.retry_same(run, "binding-a").await.unwrap();
        assert!(worker.tick().await.unwrap());
        assert_held(&h, run, &adapters, code).await;

        retry(&h, run, Some(code)).await.unwrap();
        assert!(worker.tick().await.unwrap());
        assert_eq!(adapters.sent(), 2, "{code}");
    }
}

/// The end of an attempt cannot be saved, as when its worker is killed.
const KILLED_AFTER_THE_SEND: &str = "CREATE FUNCTION {schema}.no_end() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic'; END $$; CREATE TRIGGER no_end BEFORE UPDATE OF hold_detail ON {schema}.jobs FOR EACH ROW EXECUTE FUNCTION {schema}.no_end();";

/// A marked command counts as sent, so the name is used up. The send binds the
/// caller that the person let go, and nobody else.
#[tokio::test]
async fn a_kill_after_a_named_send_uses_up_the_name() {
    for code in ["caller-changed", "repeat-too-late", "send-record-missing"] {
        let (h, run, adapters, worker) = held_under(code).await;
        retry(&h, run, Some(code)).await.unwrap();
        h.sql(KILLED_AFTER_THE_SEND).await;
        assert!(worker.tick().await.is_err(), "{code}");
        assert_eq!(adapters.sent(), 2, "{code}");
        h.sql("DROP TRIGGER no_end ON {schema}.jobs").await;
        h.sql(LAPSED).await;
        worker.tick().await.unwrap();
        let status = h.store.status(run).await.unwrap();
        assert_eq!(status.state, "attention", "{code}");
        assert_eq!(status.failure_code.as_deref(), Some("lease-lapsed"));
        assert!(status.uncertain, "{code}");
        let record = record_of(&h, run).await.unwrap();
        assert!(record.get("named").is_none(), "{code}");
        let caller = adapters.caller.lock().unwrap().map(hex::encode);
        assert_eq!(record["caller"], json!(caller), "{code}");

        *adapters.caller.lock().unwrap() = Some([0xc3; 32]);
        h.store.retry_same(run, "binding-a").await.unwrap();
        assert!(worker.tick().await.unwrap());
        assert_eq!(adapters.sent(), 2, "{code}");
        let status = h.store.status(run).await.unwrap();
        assert_eq!(status.failure_code.as_deref(), Some("caller-changed"));
    }
}

/// Two people looked and name the same code for the same attempt. One of them
/// begins the retry, the other is told to look again, and one command goes out.
#[tokio::test]
async fn two_operators_who_name_one_code_send_one_command() {
    for code in ["caller-changed", "repeat-too-late", "send-record-missing"] {
        let (h, run, adapters, worker) = held_under(code).await;
        let generation = restored_current_job(&h, run).await["generation"].clone();
        let (one, other) = tokio::join!(retry(&h, run, Some(code)), retry(&h, run, Some(code)));
        let refused = Err("retry-refused".to_owned());
        assert!(
            (one.is_ok() && other == refused) || (one == refused && other.is_ok()),
            "{code}: {one:?} {other:?}"
        );
        let job = restored_current_job(&h, run).await;
        assert_eq!(job["generation"], json!(generation.as_i64().unwrap() + 1));
        assert!(worker.tick().await.unwrap());
        assert_eq!(adapters.sent(), 2, "{code}");
    }
}

/// The name would be saved in the record that nobody can read.
#[tokio::test]
async fn no_name_sends_a_command_with_an_unreadable_record() {
    let code = "send-record-unreadable";
    let (h, run, adapters, _) = held_under(code).await;
    for named in [None, Some(code)] {
        assert_eq!(retry(&h, run, named).await, Err("retry-refused".into()));
    }
    let operator = actor("operator", true);
    let inspected = h.store.inspect_owned(run, "binding-a", &operator).await;
    assert!(!inspected.unwrap().recovery.retry_allowed);
    assert_eq!(adapters.sent(), 1);
}

/// The answer that nobody can use came before the mark. Nothing was sent, so
/// nothing is in doubt, and the next retry starts a record.
#[tokio::test]
async fn an_answer_from_before_the_mark_leaves_no_doubt() {
    let unknown = DeclaredRefusal::new("added-later").expect("bounded code");
    for doubt_before in [false, true] {
        let (h, run, adapters, worker) = if doubt_before {
            let sent = sent_once(ONE, vec![lost()]).await;
            sent.0.sql(DUE_AGAIN).await;
            sent
        } else {
            let (h, run) = before_a_message().await;
            let adapters = Arc::new(ReadyFirst::new(&h, vec![]));
            let worker = Worker::new(h.store.clone(), adapters.clone());
            (h, run, adapters, worker)
        };
        let before = record_of(&h, run).await;
        *adapters.not_ready.lock().unwrap() = Some(CallOutcome::DeclaredRefusal(unknown.clone()));
        assert!(worker.tick().await.unwrap());
        let status = h.store.status(run).await.unwrap();
        assert_eq!(status.failure_code.as_deref(), Some("invalid-response"));
        assert_eq!(status.uncertain, doubt_before);
        let state = if doubt_before { "attention" } else { "failed" };
        assert_eq!(status.state, state);
        assert_eq!(adapters.sent(), usize::from(doubt_before));
        assert_eq!(record_of(&h, run).await, before);
        assert_eq!(before.is_some(), doubt_before);
    }
}

/// The record belongs to one step of one run. Without a readable record nobody
/// knows who sent the command, so it does not go again.
#[tokio::test]
async fn a_step_in_doubt_without_its_own_record_is_held() {
    let (other, other_run, _, _) = sent_once(ONE, vec![lost()]).await;
    let foreign: Value = client(&other)
        .await
        .query_one(
            &format!(
                "SELECT sent FROM {}.jobs WHERE run_id=$1 AND step='message'",
                other.namespace
            ),
            &[&other_run],
        )
        .await
        .unwrap()
        .get(0);
    for (sent, code) in [
        (None, "send-record-missing"),
        (Some(foreign), "send-record-unreadable"),
        (Some(json!({})), "send-record-unreadable"),
    ] {
        let (h, run, adapters, worker) = sent_once(ONE, vec![lost()]).await;
        client(&h)
            .await
            .execute(
                &format!(
                    "UPDATE {}.jobs SET sent=$2 WHERE run_id=$1 AND step='message'",
                    h.namespace
                ),
                &[&run, &sent],
            )
            .await
            .unwrap();
        h.sql(DUE_AGAIN).await;
        assert!(worker.tick().await.unwrap());
        assert_held(&h, run, &adapters, code).await;
    }
}

/// The digest of the caller is in the sealed record and nowhere else.
#[tokio::test]
async fn the_caller_shows_in_no_row_and_no_answer() {
    let (h, run, adapters, worker) = sent_once(ONE, vec![lost()]).await;
    *adapters.caller.lock().unwrap() = OTHER;
    h.sql(DUE_AGAIN).await;
    assert!(worker.tick().await.unwrap());
    assert_held(&h, run, &adapters, "caller-changed").await;
    let inspected = h
        .store
        .inspect_owned(run, "binding-a", &actor("operator", true))
        .await
        .unwrap();
    let told = [
        h.durable_rows(run).await,
        serde_json::to_string(&inspected).unwrap(),
        story::story(&h.store, run).await.join("\n"),
    ];
    for text in told {
        for caller in [[0xa1; 32], [0xb2; 32]] {
            assert!(!text.contains(&hex::encode(caller)));
        }
    }
}

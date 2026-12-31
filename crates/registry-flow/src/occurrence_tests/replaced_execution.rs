// SPDX-License-Identifier: Apache-2.0
//! The engine recorded the end of an execution although its run goes on. The
//! sweep starts a successor, which continues from the ledger alone. Each test
//! requires its own empty disposable PostgreSQL ledger.
use super::desk::{admit, desk, reach, went_on, Desk};
use super::*;
use crate::engine::Engine;
use duroxide::{AppErrorKind, ErrorDetails, Event, EventKind};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration as StdDuration, Instant},
};
use tokio::time::sleep;
use uuid::Uuid;

async fn start(flow: &Flow) -> Engine {
    Engine::start(flow.clone(), StdDuration::from_secs(120))
        .await
        .unwrap()
}

/// Leave behind what the engine records after a commit that it cannot repeat:
/// the status and, at the end of the history, the event. The engine goes on
/// with an execution whose history has no such end.
async fn end_execution(db: &mut tokio_postgres::Client, run: Uuid) {
    // Duroxide updates the instance before appending history. Take that row
    // lock first, then read the last event in a fresh statement after any wait.
    let tx = db.transaction().await.unwrap();
    let instance: String = tx
        .query_one(
            "SELECT i.instance_id FROM flow_runs r
             JOIN registry_flow_engine.instances i ON i.instance_id=
               r.run_id::text||CASE WHEN r.generation=1 THEN '' ELSE '-'||r.generation END
             WHERE r.run_id=$1 FOR UPDATE OF i",
            &[&run],
        )
        .await
        .unwrap()
        .get(0);
    let row = tx
        .query_one(
            "SELECT e.execution_id,max(h.event_id)
             FROM registry_flow_engine.executions e
             JOIN registry_flow_engine.history h USING(instance_id,execution_id)
             WHERE e.instance_id=$1 AND e.status='Running' GROUP BY e.execution_id",
            &[&instance],
        )
        .await
        .unwrap();
    let (execution, last): (i64, i64) = (row.get(0), row.get(1));
    let details = ErrorDetails::Application {
        kind: AppErrorKind::OrchestrationFailed,
        message: "ended by the test".into(),
        retryable: false,
    };
    let event = Event::with_event_id(
        last as u64 + 1,
        &instance,
        execution as u64,
        None,
        EventKind::OrchestrationFailed { details },
    );
    let ended = tx
        .execute(
            "WITH ended AS (
               UPDATE registry_flow_engine.executions
               SET status='Failed',completed_at=clock_timestamp()
               WHERE instance_id=$1 AND execution_id=$2 AND status='Running'
               RETURNING completed_at)
             INSERT INTO registry_flow_engine.history
               (instance_id,execution_id,event_id,event_type,event_data,created_at)
             SELECT $1,$2,$3,'Event',$4,completed_at FROM ended",
            &[
                &instance,
                &execution,
                &(last + 1),
                &serde_json::to_string(&event).unwrap(),
            ],
        )
        .await
        .unwrap();
    assert_eq!(ended, 1);
    tx.commit().await.unwrap();
}

async fn status_of(flow: &Flow, caller: &Principal, run: Uuid) -> Status {
    flow.status(caller, run).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ended_execution_is_replaced_three_times_without_progress() {
    let owner = Arc::new(Desk::default());
    let (flow, caller, _dir) = desk(owner.clone(), 3600).await;
    let engine = start(&flow).await;
    let mut db = flow.db.protected_session().await.unwrap();
    let run = admit(&flow, &caller, "a", "clear").await;
    for (generation, delay) in [(2_i64, 0), (3, 60), (4, 300)] {
        reach(&flow, &engine, &caller, run, &["waiting"], 30).await;
        end_execution(&mut db, run).await;
        let report = engine.sweep().await.unwrap();
        assert_eq!((report.replaced, report.interrupted), (1, 0));
        assert!(db
            .query_one(
                "SELECT quiet_to=revision AND quiet_from<revision FROM flow_runs WHERE run_id=$1",
                &[&run],
            )
            .await
            .unwrap()
            .get::<_, bool>(0));
        let row = db
            .query_one(
                "SELECT r.generation,extract(epoch FROM o.next_attempt_at-clock_timestamp())::bigint
                 FROM flow_runs r JOIN flow_outbox o USING(run_id)
                 WHERE run_id=$1 AND intent='start:'||r.generation",
                &[&run],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, i64>(0), generation);
        assert!((delay - 5..=delay).contains(&row.get::<_, i64>(1)));
        // The delayed start is no missing execution.
        assert_eq!(engine.sweep().await.unwrap().replaced, 0);
        db.execute(
            "UPDATE flow_outbox SET next_attempt_at=clock_timestamp() WHERE run_id=$1 AND state='pending'",
            &[&run],
        )
        .await
        .unwrap();
        let began = Instant::now();
        while db
            .query_one(
                "SELECT count(*) FROM flow_activity_receipts WHERE run_id=$1 AND generation=$2",
                &[&run, &generation],
            )
            .await
            .unwrap()
            .get::<_, i64>(0)
            == 0
        {
            assert!(began.elapsed() < StdDuration::from_secs(30));
            engine.sweep().await.unwrap();
            sleep(StdDuration::from_millis(50)).await;
        }
    }
    reach(&flow, &engine, &caller, run, &["waiting"], 30).await;
    end_execution(&mut db, run).await;
    let report = engine.sweep().await.unwrap();
    assert_eq!((report.replaced, report.interrupted), (0, 1));
    let blocked = status_of(&flow, &caller, run).await;
    assert_eq!(blocked.state, "blocked");
    assert_eq!(blocked.reason.as_deref(), Some("execution-interrupted"));
    let replaced: i64 = db
        .query_one(
            "SELECT count(*) FROM flow_audit_intents WHERE run_id=$1 AND action='execution-replaced'",
            &[&run],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(replaced, 3);

    owner.answered.store(true, Ordering::SeqCst);
    command(&flow, &caller, run, Action::Reconcile).await;
    reach(&flow, &engine, &caller, run, &["waiting"], 30).await;
    flow.wake(&caller, run, "hint").await.unwrap();
    let status = reach(&flow, &engine, &caller, run, &["blocked", "completed"], 30).await;
    assert!(went_on(&status), "{status:?}");
    assert_eq!(owner.sends(run), 1);
    engine.stop().await.unwrap();
}

/// Cancel a run whose question has this phase while the worker is stopped, and
/// end its execution.
async fn cancelled_in_a_stop(
    flow: &Flow,
    caller: &Principal,
    owner: &Desk,
    phase: &str,
    leave_queued: bool,
) -> Uuid {
    owner.absent.store(phase == "unsent", Ordering::SeqCst);
    let engine = start(flow).await;
    let mut db = flow.db.protected_session().await.unwrap();
    let finding = if owner.hang { "blocked" } else { "clear" };
    let run = admit(flow, caller, "a", finding).await;
    let began = Instant::now();
    // The phase "unsent" is recorded before the desk is asked.
    while owner.modes(run).is_empty()
        || db
            .query_opt(
                "SELECT 1 FROM flow_effects WHERE run_id=$1 AND phase=$2
                 AND (NOT $3 OR EXISTS (
                    SELECT 1 FROM registry_flow_engine.worker_queue
                    WHERE instance_id=run_id::text AND visible_at='infinity'))",
                &[&run, &phase, &leave_queued],
            )
            .await
            .unwrap()
            .is_none()
    {
        assert!(began.elapsed() < StdDuration::from_secs(60));
        engine.sweep().await.unwrap();
        sleep(StdDuration::from_millis(50)).await;
    }
    engine.stop().await.unwrap();
    command(flow, caller, run, Action::Cancel).await;
    end_execution(&mut db, run).await;
    owner.absent.store(false, Ordering::SeqCst);
    run
}

/// The activities that the engine still has to deliver for a run. A stop can
/// leave one, which then runs before or while a successor starts.
async fn queued(db: &tokio_postgres::Client, run: Uuid) -> i64 {
    db.query_one(
        "SELECT count(*) FROM registry_flow_engine.worker_queue WHERE strpos(work_item,$1)>0",
        &[&run.to_string()],
    )
    .await
    .unwrap()
    .get(0)
}

/// Leave the successor alone with the run. What was left behind has tests of
/// its own, which use `ends_with_what_was_left`.
async fn drop_queued(db: &tokio_postgres::Client, run: Uuid) {
    db.execute(
        "DELETE FROM registry_flow_engine.worker_queue WHERE strpos(work_item,$1)>0",
        &[&run.to_string()],
    )
    .await
    .unwrap();
}

/// Sweep until the run has its receipt.
async fn receipt_by(
    flow: &Flow,
    engine: &Engine,
    caller: &Principal,
    run: Uuid,
    end: chrono::DateTime<Utc>,
) -> Status {
    loop {
        engine.sweep().await.unwrap();
        let status = status_of(flow, caller, run).await;
        assert!(Utc::now() < end, "{status:?}");
        if status.receipt.is_some() {
            return status;
        }
        sleep(StdDuration::from_millis(50)).await;
    }
}

/// How a run stops that must not send again.
async fn stops_without_a_send(lost: bool, phase: &str, asked: Mode) {
    let owner = Arc::new(Desk {
        hang: lost,
        ..Desk::default()
    });
    owner.lost_lookups.store(1_000_000, Ordering::SeqCst);
    let (flow, caller, _dir) = desk(owner.clone(), 2).await;
    let db = flow.db.protected_session().await.unwrap();
    let run = cancelled_in_a_stop(&flow, &caller, &owner, phase, false).await;
    drop_queued(&db, run).await;
    let before = owner.sends(run);

    let engine = start(&flow).await;
    assert_eq!(engine.sweep().await.unwrap().replaced, 1);
    let end = Utc::now() + Duration::seconds(30);
    let status = receipt_by(&flow, &engine, &caller, run, end).await;
    assert_eq!(status.state, "cancelled");
    assert_eq!(owner.sends(run), before);
    let modes = owner.modes(run);
    assert_eq!(modes.last(), Some(&asked), "{modes:?}");
    engine.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_successor_of_a_cancelled_run_closes_its_accepted_question() {
    stops_without_a_send(false, "accepted", Mode::Close).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_successor_of_a_cancelled_run_closes_its_uncertain_question() {
    stops_without_a_send(true, "unknown", Mode::Close).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_successor_of_a_cancelled_run_never_sends_its_unsent_question() {
    stops_without_a_send(false, "unsent", Mode::Dispatch).await;
}

/// The engine delivers the activity that a stop left behind although its
/// execution has ended. Returns what the desk was asked after the cancel.
async fn ends_with_what_was_left(phase: &str) -> Vec<Mode> {
    let owner = Arc::new(Desk::default());
    owner.lost_lookups.store(1_000_000, Ordering::SeqCst);
    let (flow, caller, _dir) = desk(owner.clone(), 2).await;
    let db = flow.db.protected_session().await.unwrap();
    // Not every stop leaves an activity. Hold the engine's next real item
    // after the desk has replied, before any worker can take it.
    db.batch_execute(
        "CREATE FUNCTION registry_flow.hold_next_activity() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
           IF EXISTS (SELECT 1 FROM registry_flow.flow_effects
                      WHERE run_id::text=NEW.instance_id AND leased_until IS NULL
                        AND (phase='accepted' OR (phase='unsent' AND reason LIKE 'repeating:owner-unavailable:%'))) THEN
             NEW.visible_at := 'infinity';
           END IF;
           RETURN NEW;
         END $$;
         CREATE TRIGGER hold_next_activity BEFORE INSERT ON registry_flow_engine.worker_queue
         FOR EACH ROW EXECUTE FUNCTION registry_flow.hold_next_activity();",
    )
    .await
    .unwrap();
    let run = cancelled_in_a_stop(&flow, &caller, &owner, phase, true).await;
    assert!(queued(&db, run).await > 0);
    db.batch_execute(
        "ALTER TABLE registry_flow_engine.worker_queue DISABLE TRIGGER hold_next_activity",
    )
    .await
    .unwrap();
    let released = db
        .execute(
            "UPDATE registry_flow_engine.worker_queue SET visible_at=clock_timestamp()
             WHERE instance_id=$1 AND visible_at='infinity' AND attempt_count=0",
            &[&run.to_string()],
        )
        .await
        .unwrap();
    assert_eq!(released, 1);
    let before = owner.modes(run).len();

    let engine = start(&flow).await;
    let began = Instant::now();
    while queued(&db, run).await > 0 {
        assert!(began.elapsed() < StdDuration::from_secs(30));
        sleep(StdDuration::from_millis(20)).await;
    }
    let end = Utc::now() + Duration::seconds(30);
    let status = receipt_by(&flow, &engine, &caller, run, end).await;
    assert_eq!(status.state, "cancelled");
    engine.stop().await.unwrap();
    let generation = db
        .query_one("SELECT generation FROM flow_runs WHERE run_id=$1", &[&run])
        .await
        .unwrap()
        .get::<_, i64>(0);
    println!("generation {generation}, {:?}", owner.modes(run));
    owner.modes(run)[before..].to_vec()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_run_ends_with_the_activity_that_a_stop_left_behind() {
    assert_eq!(ends_with_what_was_left("accepted").await, [Mode::Close]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unsent_question_stays_unsent_with_the_activity_that_a_stop_left_behind() {
    assert_eq!(ends_with_what_was_left("unsent").await, []);
}

/// An execution is replaced while it closes the question of a cancelled run.
/// Its successor starts before the replaced execution goes on, or after it.
/// The run ends long before the lease of the request does.
async fn replaced_while(held: impl Fn(&Desk) -> &AtomicBool, successor_waits: bool) {
    let owner = Arc::new(Desk::default());
    let (flow, caller, _dir) = desk(owner.clone(), 3600).await;
    let engine = start(&flow).await;
    let mut db = flow.db.protected_session().await.unwrap();
    let run = admit(&flow, &caller, "a", "clear").await;
    reach(&flow, &engine, &caller, run, &["waiting"], 30).await;
    held(&owner).store(true, Ordering::SeqCst);
    command(&flow, &caller, run, Action::Cancel).await;
    engine.sweep().await.unwrap();
    tokio::time::timeout(StdDuration::from_secs(30), owner.in_flight.notified())
        .await
        .unwrap();
    end_execution(&mut db, run).await;
    assert_eq!(engine.sweep().await.unwrap().replaced, 1);
    let leased = "SELECT leased_until FROM flow_effects WHERE run_id=$1";
    let lease: chrono::DateTime<Utc> = db.query_one(leased, &[&run]).await.unwrap().get(0);
    // Four attempts of 30 seconds.
    assert!(lease <= Utc::now() + Duration::seconds(4 * 30));
    if successor_waits {
        // It finds the lease and records its wait until the end of it.
        let began = Instant::now();
        while db
            .query_opt(
                "SELECT 1 FROM flow_runs WHERE run_id=$1 AND generation=2
                 AND wait_revision=revision AND check_expected_at>=$2",
                &[&run, &(lease - Duration::seconds(1))],
            )
            .await
            .unwrap()
            .is_none()
        {
            assert!(began.elapsed() < StdDuration::from_secs(30));
            engine.sweep().await.unwrap();
            sleep(StdDuration::from_millis(50)).await;
        }
        let kept: Option<chrono::DateTime<Utc>> =
            db.query_one(leased, &[&run]).await.unwrap().get(0);
        assert_eq!(kept, Some(lease));
    }
    owner.release.notify_one();
    if !successor_waits {
        let began = Instant::now();
        while queued(&db, run).await > 0 {
            assert!(began.elapsed() < StdDuration::from_secs(30));
            sleep(StdDuration::from_millis(20)).await;
        }
    }
    // Nobody waits for the end of the lease.
    let end = lease - Duration::seconds(60);
    let status = receipt_by(&flow, &engine, &caller, run, end).await;
    assert_eq!(status.state, "cancelled");
    let modes = owner.modes(run);
    let closes = modes.iter().filter(|m| **m == Mode::Close).count();
    assert_eq!((owner.sends(run), closes), (1, 1), "{modes:?}");
    engine.stop().await.unwrap();
    let asked = owner.closed.lock().unwrap()[0];
    println!("lease until {lease}, close at {asked}, {modes:?}");
}

/// The answer to a request that has left counts, whoever sent it. Until then
/// the request keeps its lease, and the successor asks nobody. The answer
/// wakes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_answer_to_a_replaced_execution_ends_a_cancelled_run() {
    replaced_while(|desk| &desk.pause_close, true).await;
}

/// The replaced execution has reserved the request and does not send it. It
/// gives the lease back, and the successor that waits for it asks at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_that_a_replaced_execution_did_not_send_wakes_the_successor() {
    replaced_while(|desk| &desk.pause_access, true).await;
}

/// The same when the successor starts only after the lease was given back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_that_a_replaced_execution_did_not_send_leaves_no_lease() {
    replaced_while(|desk| &desk.pause_access, false).await;
}

/// The first worker died after its request may have left. The lookup of the
/// second one is stopped before it is sent. The lease that comes back belongs
/// to that lookup, so the successor looks up as well and sends nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lease_that_comes_back_never_permits_a_second_send() {
    let owner = Arc::new(Desk::default());
    let (flow, caller, _dir) = desk(owner.clone(), 3600).await;
    let db = flow.db.protected_session().await.unwrap();
    let run = admit(&flow, &caller, "a", "clear").await;
    let work = |generation, first| {
        let flow = flow.clone();
        tokio::spawn(async move {
            for invocation in first.. {
                let ticket = Ticket {
                    run,
                    generation,
                    invocation,
                };
                let turn = flow
                    .tick(ticket, false, 120_000, INTERPRETER_VERSION_V2)
                    .await;
                match turn.unwrap() {
                    Turn::Continue => {}
                    turn => return turn,
                }
            }
            unreachable!()
        })
    };
    let in_flight = || tokio::time::timeout(StdDuration::from_secs(30), owner.in_flight.notified());
    owner.pause.store(true, Ordering::SeqCst);
    let died = work(1, 1);
    in_flight().await.unwrap();
    died.abort();
    assert!(died.await.is_err_and(|e| e.is_cancelled()));
    db.execute(
        "UPDATE flow_effects SET leased_until=clock_timestamp(),next_check=clock_timestamp()
         WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();

    owner.pause_access.store(true, Ordering::SeqCst);
    let replaced = work(1, 100);
    in_flight().await.unwrap();
    db.execute("UPDATE flow_runs SET generation=2 WHERE run_id=$1", &[&run])
        .await
        .unwrap();
    owner.release.notify_one();
    assert!(matches!(replaced.await.unwrap(), Turn::Fenced));
    let effect = db
        .query_one(
            "SELECT phase,attempts,leased_until IS NULL AND first_handed_at IS NOT NULL
             FROM flow_effects WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap();
    assert_eq!(
        (effect.get::<_, &str>(0), effect.get::<_, i16>(1)),
        ("reserved", 1)
    );
    assert!(effect.get::<_, bool>(2));

    owner.found.store(true, Ordering::SeqCst);
    assert!(matches!(work(2, 1).await.unwrap(), Turn::Until(_)));
    assert_eq!(
        owner.modes(run),
        [Mode::Dispatch, Mode::Lookup, Mode::Lookup]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_successor_of_an_expired_run_never_sends_its_unsent_question() {
    let owner = Arc::new(Desk::default());
    owner.absent.store(true, Ordering::SeqCst);
    let (flow, caller, _dir) = desk(owner.clone(), 2).await;
    let engine = start(&flow).await;
    let mut db = flow.db.protected_session().await.unwrap();
    let run = admit(&flow, &caller, "a", "clear").await;
    let began = Instant::now();
    while owner.sends(run) == 0 {
        assert!(began.elapsed() < StdDuration::from_secs(30));
        engine.sweep().await.unwrap();
        sleep(StdDuration::from_millis(50)).await;
    }
    reach(&flow, &engine, &caller, run, &["waiting"], 30).await;
    engine.stop().await.unwrap();
    // Let the deadline of the process pass, in both places that record it.
    let row = db
        .query_one("SELECT state FROM flow_execution WHERE run_id=$1", &[&run])
        .await
        .unwrap();
    let mut state: Value = row.get(0);
    let past = Utc::now() - Duration::seconds(1);
    state["deadline"] = json!(past.timestamp_millis());
    let past = chrono::DateTime::from_timestamp_millis(past.timestamp_millis()).unwrap();
    db.execute(
        "UPDATE flow_execution SET state=$2,state_digest=$3,deadline=$4 WHERE run_id=$1",
        &[&run, &state, &crate::model::digest(&state).unwrap(), &past],
    )
    .await
    .unwrap();
    end_execution(&mut db, run).await;
    drop_queued(&db, run).await;
    owner.absent.store(false, Ordering::SeqCst);
    let before = owner.sends(run);

    let engine = start(&flow).await;
    assert_eq!(engine.sweep().await.unwrap().replaced, 1);
    for _ in 0..60 {
        engine.sweep().await.unwrap();
        sleep(StdDuration::from_millis(100)).await;
    }
    let generation: i64 = db
        .query_one(
            "SELECT generation FROM flow_activity_receipts WHERE run_id=$1 ORDER BY 1 DESC LIMIT 1",
            &[&run],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(generation, 2);
    assert_eq!(owner.sends(run), before);
    engine.stop().await.unwrap();
}

/// The handler meets an absent database after the desk has answered. A stop
/// does not wait for the database, and the next start asks the desk again
/// by the same key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_during_a_lost_connection_ends_in_time_and_repeats_no_send() {
    let owner = Arc::new(Desk::default());
    owner.pause.store(true, Ordering::SeqCst);
    let (flow, caller, _dir) = desk(owner.clone(), 2).await;
    let engine = start(&flow).await;
    let run = admit(&flow, &caller, "a", "clear").await;
    engine.sweep().await.unwrap();
    tokio::time::timeout(StdDuration::from_secs(30), owner.in_flight.notified())
        .await
        .unwrap();
    let mut server = url::Url::parse(&std::env::var("FLOW_TEST_DATABASE_URL").unwrap()).unwrap();
    let name = server.path().trim_start_matches('/').to_owned();
    server.set_path("/postgres");
    let (admin, connection) = tokio_postgres::connect(server.as_str(), tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(connection);
    admin
        .batch_execute(&format!(
            "ALTER DATABASE \"{name}\" ALLOW_CONNECTIONS false"
        ))
        .await
        .unwrap();
    admin
        .execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=$1",
            &[&name],
        )
        .await
        .unwrap();
    owner.release.notify_one();
    sleep(StdDuration::from_secs(2)).await;
    let began = Instant::now();
    if let Err(error) = engine.stop().await {
        eprintln!("The stop ended without the database: {error:?}");
    }
    assert!(began.elapsed() < StdDuration::from_secs(7));
    admin
        .batch_execute(&format!("ALTER DATABASE \"{name}\" ALLOW_CONNECTIONS true"))
        .await
        .unwrap();
    let db = flow.db.protected_session().await.unwrap();
    let ended: i64 = db
        .query_one(
            "SELECT count(*) FROM registry_flow_engine.executions WHERE status='Failed'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(ended, 0, "the stop ended the execution of the run");
    // The reservation of the lost send ends after four attempt times.
    db.execute(
        "UPDATE flow_effects SET leased_until=clock_timestamp(),next_check=clock_timestamp() WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    owner.found.store(true, Ordering::SeqCst);
    owner.answered.store(true, Ordering::SeqCst);
    let engine = start(&flow).await;
    let status = reach(&flow, &engine, &caller, run, &["blocked", "completed"], 90).await;
    assert!(went_on(&status), "{status:?}");
    assert_eq!(owner.sends(run), 1);
    engine.stop().await.unwrap();
}

/// The engine lost the timer of a run but calls the run running.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_run_continues_in_a_new_execution() {
    let owner = Arc::new(Desk::default());
    let (flow, caller, _dir) = desk(owner.clone(), 3600).await;
    let engine = start(&flow).await;
    let db = flow.db.protected_session().await.unwrap();
    let run = admit(&flow, &caller, "a", "clear").await;
    reach(&flow, &engine, &caller, run, &["waiting"], 30).await;
    owner.answered.store(true, Ordering::SeqCst);
    // The engine creates the timer shortly after the run has recorded its wait.
    let timer = "DELETE FROM registry_flow_engine.orchestrator_queue
        WHERE instance_id=$1::uuid::text AND visible_at>clock_timestamp()+interval '1 minute'";
    let began = Instant::now();
    while db.execute(timer, &[&run]).await.unwrap() == 0 {
        assert!(began.elapsed() < StdDuration::from_secs(30));
        sleep(StdDuration::from_millis(50)).await;
    }
    for sql in [
        "UPDATE flow_runs SET check_expected_at=clock_timestamp()-interval '50 minutes' WHERE run_id=$1",
        "UPDATE flow_effects SET next_check=clock_timestamp()-interval '50 minutes' WHERE run_id=$1",
    ] {
        assert_eq!(db.execute(sql, &[&run]).await.unwrap(), 1);
    }
    // A late start leaves the same picture for a while, so the first sight
    // of an overdue run changes nothing.
    for _ in 0..3 {
        let report = engine.sweep().await.unwrap();
        assert_eq!((report.replaced, report.stalled), (0, 0));
    }
    for (_, since) in engine.overdue.lock().unwrap().values_mut() {
        *since -= crate::engine::STALLED;
    }
    let report = engine.sweep().await.unwrap();
    assert_eq!(
        (report.replaced, report.interrupted, report.stalled),
        (1, 0, 0)
    );
    let status = reach(&flow, &engine, &caller, run, &["blocked", "completed"], 30).await;
    assert!(went_on(&status), "{status:?}");
    assert_eq!(
        owner.modes(run),
        [Mode::Dispatch, Mode::Lookup, Mode::Lookup]
    );
    // The old execution wakes up, meets the generation fence and ends. It
    // asks nobody and records nothing.
    let done = "SELECT count(*) FROM flow_activity_receipts WHERE run_id=$1 AND generation=1";
    let before: i64 = db.query_one(done, &[&run]).await.unwrap().get(0);
    let asked = owner.modes(run).len();
    let began = Instant::now();
    loop {
        engine.sweep().await.unwrap();
        let state: String = db
            .query_one(
                "SELECT status FROM registry_flow_engine.executions WHERE instance_id=$1::uuid::text",
                &[&run],
            )
            .await
            .unwrap()
            .get(0);
        if state == "Completed" {
            break;
        }
        assert!(began.elapsed() < StdDuration::from_secs(30), "{state}");
        sleep(StdDuration::from_millis(50)).await;
    }
    let after: i64 = db.query_one(done, &[&run]).await.unwrap().get(0);
    assert_eq!((after, owner.modes(run).len()), (before, asked));
    engine.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_run_that_may_not_be_replaced_is_reported_and_keeps_waiting() {
    let owner = Arc::new(Desk::default());
    let (flow, caller, _dir) = desk(owner.clone(), 3600).await;
    let engine = start(&flow).await;
    let db = flow.db.protected_session().await.unwrap();
    let run = admit(&flow, &caller, "a", "clear").await;
    reach(&flow, &engine, &caller, run, &["waiting"], 30).await;
    // Three replacements without progress have already taken place.
    db.execute(
        "INSERT INTO flow_audit_intents (event_id,run_id,action,actor_key,detail)
         VALUES ($2,$1,'execution-replaced','worker','{\"generation\":1,\"repeats\":2}')",
        &[&run, &Uuid::new_v4()],
    )
    .await
    .unwrap();
    db.execute(
        "UPDATE flow_runs SET check_expected_at=clock_timestamp()-interval '50 minutes' WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    engine.sweep().await.unwrap();
    for (_, since) in engine.overdue.lock().unwrap().values_mut() {
        *since -= crate::engine::STALLED;
    }
    let report = engine.sweep().await.unwrap();
    assert_eq!(
        (report.replaced, report.interrupted, report.stalled),
        (0, 0, 1)
    );
    assert!((2990..3100).contains(&report.stalled_seconds), "{report:?}");
    assert_eq!(status_of(&flow, &caller, run).await.state, "waiting");
    engine.stop().await.unwrap();
}

/// A run whose row stays locked costs one step, not the turn of the others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_step_that_cannot_finish_leaves_the_other_runs_their_turn() {
    let owner = Arc::new(Desk::default());
    let (flow, caller, _dir) = desk(owner.clone(), 3600).await;
    let engine = start(&flow).await;
    let mut runs = vec![];
    for key in ["a", "b", "c"] {
        runs.push(admit(&flow, &caller, key, "clear").await);
    }
    for run in &runs {
        started(&flow, &engine, &caller, *run).await;
    }
    let mut db = flow.db.protected_session().await.unwrap();
    for run in &runs {
        end_execution(&mut db, *run).await;
    }
    let mut holder = flow.db.protected_session().await.unwrap();
    let held = holder.transaction().await.unwrap();
    held.batch_execute("SET LOCAL idle_in_transaction_session_timeout=0")
        .await
        .unwrap();
    held.execute(
        "SELECT 1 FROM flow_runs WHERE run_id=$1 FOR UPDATE",
        &[&runs[0]],
    )
    .await
    .unwrap();
    let report = engine.sweep().await.unwrap();
    assert_eq!((report.replaced, report.unavailable), (2, 1));
    held.rollback().await.unwrap();
    let report = engine.sweep().await.unwrap();
    assert_eq!((report.replaced, report.unavailable), (1, 0));
    engine.stop().await.unwrap();
}

/// End the current execution after enough activities to count as progress.
async fn end_after_progress(db: &mut tokio_postgres::Client, run: Uuid) {
    db.execute(
        "INSERT INTO flow_activity_receipts (run_id,generation,invocation,receipt)
         SELECT run_id,generation,1000+n,'{}' FROM flow_runs,generate_series(1,8) n WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    end_execution(db, run).await;
}

/// The seconds until the next start, which then becomes due at once.
async fn skip_pause(db: &tokio_postgres::Client, run: Uuid) -> i64 {
    let pause = db
        .query_one(
            "SELECT extract(epoch FROM o.next_attempt_at-clock_timestamp())::bigint
             FROM flow_runs r JOIN flow_outbox o USING(run_id)
             WHERE run_id=$1 AND intent='start:'||r.generation",
            &[&run],
        )
        .await
        .unwrap()
        .get(0);
    db.execute(
        "UPDATE flow_outbox SET next_attempt_at=clock_timestamp() WHERE run_id=$1 AND state='pending'",
        &[&run],
    )
    .await
    .unwrap();
    pause
}

/// Wait until the current execution has started and asks no more.
async fn started(flow: &Flow, engine: &Engine, caller: &Principal, run: Uuid) {
    let db = flow.db.protected_session().await.unwrap();
    let began = Instant::now();
    while !db
        .query_one(
            "SELECT r.check_expected_at IS NOT NULL AND EXISTS(SELECT 1 FROM flow_outbox o
               WHERE o.run_id=r.run_id AND intent='start:'||r.generation AND o.state='delivered')
             FROM flow_runs r WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap()
        .get::<_, bool>(0)
    {
        assert!(began.elapsed() < StdDuration::from_secs(30));
        engine.sweep().await.unwrap();
        sleep(StdDuration::from_millis(50)).await;
    }
    reach(flow, engine, caller, run, &["waiting"], 30).await;
}

/// The engine calls the first execution running for good. Its successors take
/// each other's place all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_earlier_execution_that_stays_running_holds_up_no_replacement() {
    let (flow, caller, _dir) = desk(Arc::new(Desk::default()), 3600).await;
    let engine = start(&flow).await;
    let mut db = flow.db.protected_session().await.unwrap();
    let run = admit(&flow, &caller, "a", "clear").await;
    started(&flow, &engine, &caller, run).await;
    end_after_progress(&mut db, run).await;
    assert_eq!(engine.sweep().await.unwrap().replaced, 1);
    started(&flow, &engine, &caller, run).await;
    let first = "SELECT status FROM registry_flow_engine.executions WHERE instance_id=$1";
    let name = run.to_string();
    db.execute(
        "UPDATE registry_flow_engine.executions SET status='Running',completed_at=NULL
         WHERE instance_id=$1",
        &[&name],
    )
    .await
    .unwrap();
    end_after_progress(&mut db, run).await;
    assert_eq!(engine.sweep().await.unwrap().replaced, 1);
    started(&flow, &engine, &caller, run).await;
    assert_eq!(engine.sweep().await.unwrap().unavailable, 0);
    let pending = "SELECT count(*) FROM flow_outbox WHERE run_id=$1 AND state='pending'";
    let pending: i64 = db.query_one(pending, &[&run]).await.unwrap().get(0);
    assert_eq!(pending, 0);
    let status: String = db.query_one(first, &[&name]).await.unwrap().get(0);
    assert_eq!(status, "Running");
    engine.stop().await.unwrap();
}

/// Engine instances, history events, receipts and outbox rows of one run.
async fn left_behind(db: &tokio_postgres::Client, run: Uuid) -> [i64; 4] {
    let row = db
        .query_one(
            "SELECT (SELECT count(*) FROM registry_flow_engine.instances
                 WHERE starts_with(instance_id,$1::uuid::text)),
               (SELECT count(*) FROM registry_flow_engine.history
                 WHERE starts_with(instance_id,$1::uuid::text)),
               (SELECT count(*) FROM flow_activity_receipts WHERE run_id=$1),
               (SELECT count(*) FROM flow_outbox WHERE run_id=$1)",
            &[&run],
        )
        .await
        .unwrap();
    [0, 1, 2, 3].map(|n| row.get(n))
}

const OFTEN: Option<&str> = Some("execution-restarted-often");

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_that_is_replaced_often_slows_down_says_so_and_leaves_little_behind() {
    let owner = Arc::new(Desk::default());
    let (flow, caller, _dir) = desk(owner.clone(), 3600).await;
    let engine = start(&flow).await;
    let mut db = flow.db.protected_session().await.unwrap();
    let run = admit(&flow, &caller, "a", "clear").await;
    let mut sizes = vec![];
    for (n, wanted) in [0, 0, 0, 0, 0, 300, 600, 1200, 2400, 3600, 3600, 3600]
        .into_iter()
        .enumerate()
    {
        started(&flow, &engine, &caller, run).await;
        end_after_progress(&mut db, run).await;
        let report = engine.sweep().await.unwrap();
        assert_eq!((report.replaced, report.interrupted), (1, 0));
        let often = n + 1 >= 6;
        assert_eq!(report.restarted, usize::from(often), "{n}");
        let status = status_of(&flow, &caller, run).await;
        assert_eq!(status.state, "waiting");
        assert_eq!(status.reason.as_deref() == OFTEN, often, "{n}");
        let pause = skip_pause(&db, run).await;
        assert!((wanted - 5..=wanted).contains(&pause), "{n}: {pause}");
        started(&flow, &engine, &caller, run).await;
        sizes.push(left_behind(&db, run).await);
    }
    assert_eq!(sizes[11][0], 2, "{sizes:?}");
    for (late, early) in sizes[11].iter().zip(sizes[3]) {
        assert!(*late <= early + 10, "{sizes:?}");
    }
    assert_eq!(owner.sends(run), 1);

    // A restart of Flow forgets nothing. After a reconcile the count begins
    // again.
    engine.stop().await.unwrap();
    let engine = start(&flow).await;
    assert_eq!(engine.sweep().await.unwrap().restarted, 1);
    command(&flow, &caller, run, Action::Reconcile).await;
    assert_ne!(
        status_of(&flow, &caller, run).await.reason.as_deref(),
        OFTEN
    );
    started(&flow, &engine, &caller, run).await;
    end_after_progress(&mut db, run).await;
    let report = engine.sweep().await.unwrap();
    assert_eq!((report.replaced, report.restarted), (1, 0));
    assert!(skip_pause(&db, run).await <= 0);
    started(&flow, &engine, &caller, run).await;
    owner.answered.store(true, Ordering::SeqCst);
    flow.wake(&caller, run, "hint").await.unwrap();
    let status = reach(&flow, &engine, &caller, run, &["blocked", "completed"], 30).await;
    assert!(went_on(&status), "{status:?}");
    assert_eq!(owner.sends(run), 1);
    engine.stop().await.unwrap();
}

/// Record earlier replacements, each this many minutes before the next.
async fn replaced_before(db: &tokio_postgres::Client, run: Uuid, times: i32, minutes: i32) {
    db.execute(
        "INSERT INTO flow_audit_intents (event_id,run_id,action,actor_key,detail,recorded_at)
         SELECT gen_random_uuid(),$1,'execution-replaced','worker',
           jsonb_build_object('generation',2-n,'repeats',0,'pauseSeconds',0),
           clock_timestamp()-n*$3::int*interval '1 minute' FROM generate_series(1,$2::int) n",
        &[&run, &times, &minutes],
    )
    .await
    .unwrap();
}

/// A step that breaks its execution twice an hour never slows the run down,
/// but somebody has to look at it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_that_is_replaced_slowly_all_day_says_so_without_a_pause() {
    let owner = Arc::new(Desk::default());
    let (flow, caller, _dir) = desk(owner.clone(), 3600).await;
    let engine = start(&flow).await;
    let mut db = flow.db.protected_session().await.unwrap();
    let run = admit(&flow, &caller, "a", "clear").await;
    started(&flow, &engine, &caller, run).await;
    assert_eq!(status_of(&flow, &caller, run).await.reason, None);
    replaced_before(&db, run, 5, 31).await;
    end_after_progress(&mut db, run).await;
    let report = engine.sweep().await.unwrap();
    assert_eq!((report.replaced, report.restarted), (1, 1));
    let status = status_of(&flow, &caller, run).await;
    assert_eq!(status.reason.as_deref(), OFTEN);
    assert!(skip_pause(&db, run).await <= 0);
    started(&flow, &engine, &caller, run).await;
    // A day later the sign is gone, and so it is once a step is confirmed.
    for (hours, sign) in [(25, 0), (-25, 1)] {
        db.execute(
            "UPDATE flow_outbox SET delivered_at=delivered_at-$2::int*interval '1 hour'
             WHERE run_id=$1 AND intent='start:2'",
            &[&run, &hours],
        )
        .await
        .unwrap();
        assert_eq!(engine.sweep().await.unwrap().restarted, sign);
        let status = status_of(&flow, &caller, run).await;
        assert_eq!(status.reason.as_deref() == OFTEN, sign == 1);
    }
    owner.answered.store(true, Ordering::SeqCst);
    flow.wake(&caller, run, "hint").await.unwrap();
    let status = reach(&flow, &engine, &caller, run, &["blocked", "completed"], 30).await;
    assert!(went_on(&status), "{status:?}");
    assert_ne!(status.reason.as_deref(), OFTEN);
    assert_eq!(engine.sweep().await.unwrap().restarted, 0);
    engine.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancel_does_not_wait_for_the_pause_of_a_replacement() {
    let owner = Arc::new(Desk::default());
    let (flow, caller, _dir) = desk(owner.clone(), 3600).await;
    let engine = start(&flow).await;
    let mut db = flow.db.protected_session().await.unwrap();
    let run = admit(&flow, &caller, "a", "clear").await;
    started(&flow, &engine, &caller, run).await;
    replaced_before(&db, run, 5, 1).await;
    end_after_progress(&mut db, run).await;
    assert_eq!(engine.sweep().await.unwrap().replaced, 1);
    // A hint waits for the start, a command makes it due.
    flow.wake(&caller, run, "hint").await.unwrap();
    engine.sweep().await.unwrap();
    let waits = "SELECT started_at IS NULL FROM flow_runs WHERE run_id=$1";
    assert!(db
        .query_one(waits, &[&run])
        .await
        .unwrap()
        .get::<_, bool>(0));
    command(&flow, &caller, run, Action::Cancel).await;
    let began = Instant::now();
    while status_of(&flow, &caller, run).await.receipt.is_none() {
        assert!(began.elapsed() < StdDuration::from_secs(30));
        engine.sweep().await.unwrap();
        sleep(StdDuration::from_millis(50)).await;
    }
    assert_eq!(owner.sends(run), 1);
    engine.stop().await.unwrap();
}

/// A command moves a run on without an appointment. If its nudge is lost, the
/// sweep takes the run up. A run that waits for its operator has none either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_without_an_appointment_is_taken_up_unless_it_waits_for_its_operator() {
    let owner = Arc::new(Desk::default());
    let (flow, caller, _dir) = desk(owner.clone(), 3600).await;
    let engine = start(&flow).await;
    let db = flow.db.protected_session().await.unwrap();
    let mut runs = vec![];
    for state in ["waiting", "blocked"] {
        let run = admit(&flow, &caller, state, "clear").await;
        started(&flow, &engine, &caller, run).await;
        db.execute(
            "UPDATE flow_runs SET state=$2,check_expected_at=NULL,wait_revision=NULL,
             checked_at=clock_timestamp()-interval '50 minutes' WHERE run_id=$1",
            &[&run, &state],
        )
        .await
        .unwrap();
        runs.push(run);
    }
    assert_eq!(engine.sweep().await.unwrap().replaced, 0);
    for (_, since) in engine.overdue.lock().unwrap().values_mut() {
        *since -= crate::engine::STALLED;
    }
    let report = engine.sweep().await.unwrap();
    assert_eq!((report.replaced, report.stalled), (1, 0));
    started(&flow, &engine, &caller, runs[0]).await;
    assert_eq!(status_of(&flow, &caller, runs[1]).await.state, "blocked");
    assert_eq!(engine.sweep().await.unwrap().replaced, 0);
    engine.stop().await.unwrap();
}

/// Three runs that meet the time limit of the database end the turn of the
/// sweep. The next one begins after them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn runs_that_cannot_be_read_do_not_keep_the_next_sweep_from_the_others() {
    let owner = Arc::new(Desk::default());
    let (flow, caller, _dir) = desk(owner.clone(), 3600).await;
    let engine = Arc::new(start(&flow).await);
    let mut runs = vec![];
    for key in ["a", "b", "c", "d"] {
        runs.push(admit(&flow, &caller, key, "clear").await);
    }
    let mut db = flow.db.protected_session().await.unwrap();
    for run in &runs {
        started(&flow, &engine, &caller, *run).await;
    }
    for run in &runs {
        end_execution(&mut db, *run).await;
    }
    runs.sort();
    let mut holder = flow.db.protected_session().await.unwrap();
    let held = holder.transaction().await.unwrap();
    held.batch_execute("SET LOCAL idle_in_transaction_session_timeout=0")
        .await
        .unwrap();
    held.execute(
        "SELECT 1 FROM flow_runs WHERE run_id=ANY($1) FOR UPDATE",
        &[&&runs[..3]],
    )
    .await
    .unwrap();
    let report = engine.sweep().await.unwrap();
    assert_eq!((report.replaced, report.unavailable), (0, 3));
    let next = tokio::spawn({
        let engine = engine.clone();
        async move { engine.sweep().await }
    });
    let began = Instant::now();
    let generation = "SELECT generation FROM flow_runs WHERE run_id=$1";
    while db
        .query_one(generation, &[&runs[3]])
        .await
        .unwrap()
        .get::<_, i64>(0)
        == 1
    {
        assert!(began.elapsed() < StdDuration::from_secs(20));
        sleep(StdDuration::from_millis(50)).await;
    }
    held.rollback().await.unwrap();
    assert_eq!(next.await.unwrap().unwrap().replaced, 4);
    engine.stop().await.unwrap();
}

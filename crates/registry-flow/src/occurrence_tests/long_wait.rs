// SPDX-License-Identifier: Apache-2.0
//! Waits with many checks. The desk is asked once per hour, so only hints
//! drive the runs. Each test requires its own empty disposable PostgreSQL
//! ledger and a superuser.
use super::desk::{accepted, admit, desk, reach, went_on, Desk};
use super::*;
use crate::{db::intent, engine::Engine};
use std::{
    sync::atomic::Ordering,
    time::{Duration as StdDuration, Instant},
};
use tokio::time::sleep;
use uuid::Uuid;

const HOUR: u32 = 3600;
const LIMIT: StdDuration = StdDuration::from_secs(30);
/// A history changes after this many activities.
const TURNS: i64 = 32;
const ERASED: &str =
    "SELECT count(*) FROM flow_runs WHERE run_id=$1 AND history_erased_at IS NOT NULL";

struct Wait {
    owner: Arc<Desk>,
    flow: Flow,
    caller: Principal,
    engine: Engine,
    db: deadpool_postgres::Client,
    _dir: tempfile::TempDir,
}

/// The largest amount of stored history and receipts seen for one run.
#[derive(Debug, Default, PartialEq)]
struct Size {
    executions: i64,
    events: i64,
    bytes: i64,
    receipts: i64,
}

impl Wait {
    async fn begin() -> Self {
        Self::with(Desk::default()).await
    }

    async fn with(desk_of: Desk) -> Self {
        Self::every(HOUR, desk_of).await
    }

    /// The desk is asked again after so many seconds.
    async fn every(seconds: u32, desk_of: Desk) -> Self {
        let owner = Arc::new(desk_of);
        let (flow, caller, _dir) = desk(owner.clone(), seconds).await;
        let engine = Self::engine(&flow).await;
        let db = flow.db.protected_session().await.unwrap();
        Self {
            owner,
            flow,
            caller,
            engine,
            db,
            _dir,
        }
    }

    async fn engine(flow: &Flow) -> Engine {
        Engine::start(flow.clone(), StdDuration::from_secs(120))
            .await
            .unwrap()
    }

    async fn restart(&mut self) {
        self.engine.stop().await.unwrap();
        self.engine = Self::engine(&self.flow).await;
    }

    async fn run(&self, key: &str) -> Uuid {
        self.run_with(key, "clear").await
    }

    async fn run_with(&self, key: &str, finding: &str) -> Uuid {
        let run = admit(&self.flow, &self.caller, key, finding).await;
        reach(
            &self.flow,
            &self.engine,
            &self.caller,
            run,
            &["waiting"],
            60,
        )
        .await;
        run
    }

    async fn status(&self, run: Uuid) -> Status {
        self.flow.status(&self.caller, run).await.unwrap()
    }

    async fn number(&self, sql: &str, run: Uuid) -> i64 {
        self.db.query_one(sql, &[&run]).await.unwrap().get(0)
    }

    /// Sweep until the run has finished `turns` activities and waits again.
    async fn finished(&self, run: Uuid, turns: i64) {
        let began = Instant::now();
        loop {
            self.engine.sweep().await.unwrap();
            let status = self.status(run).await;
            if self.turns(run).await >= turns && status.state == "waiting" {
                return;
            }
            assert!(began.elapsed() < LIMIT, "{status:?}");
            sleep(StdDuration::from_millis(5)).await;
        }
    }

    async fn turns(&self, run: Uuid) -> i64 {
        self.number(
            "SELECT coalesce(max(invocation),0) FROM flow_activity_receipts
             WHERE run_id=$1 AND generation=(SELECT max(generation) FROM flow_activity_receipts WHERE run_id=$1)",
            run,
        )
        .await
    }

    /// A hint makes the next check due: one activity asks, one waits again.
    async fn hint(&self, run: Uuid) {
        let turns = self.turns(run).await;
        let event = Uuid::new_v4().to_string();
        self.flow.wake(&self.caller, run, &event).await.unwrap();
        self.finished(run, turns + 2).await;
    }

    /// Record a wake that makes no check due.
    async fn nudge(&self, run: Uuid) {
        let current = "SELECT generation FROM flow_runs WHERE run_id=$1";
        let generation = self.number(current, run).await;
        let mut client = self.flow.db.client().await.unwrap();
        let tx = client.transaction().await.unwrap();
        let part = format!("wake:{generation}:{}", Uuid::new_v4());
        intent(&tx, run, &part).await.unwrap();
        tx.commit().await.unwrap();
    }

    /// A wake without a due check is one activity.
    async fn turn(&self, run: Uuid) {
        let turns = self.turns(run).await;
        self.nudge(run).await;
        self.finished(run, turns + 1).await;
    }

    /// The messages of this kind that the engine has for a run.
    async fn messages(&self, run: Uuid, kind: &str) -> i64 {
        let sql = format!(
            "SELECT count(*) FROM registry_flow_engine.orchestrator_queue
             WHERE instance_id=$1::uuid::text AND work_item LIKE '%{kind}%'"
        );
        self.number(&sql, run).await
    }

    /// Stop the worker when a step has recorded the wait for the desk and the
    /// engine has not set the timer for it. Returns the time of the check.
    async fn stop_before_the_timer(&self, run: Uuid) -> chrono::DateTime<Utc> {
        // The engine sets the first timer shortly after the recorded wait.
        let began = Instant::now();
        while self.messages(run, "TimerFired").await == 0 {
            assert!(began.elapsed() < LIMIT);
            sleep(StdDuration::from_millis(20)).await;
        }
        self.nudge(run).await;
        // The next step waits for this lock until the engine is stopping.
        let mut holder = self.flow.db.protected_session().await.unwrap();
        let held = holder.transaction().await.unwrap();
        held.batch_execute("SET LOCAL idle_in_transaction_session_timeout=0")
            .await
            .unwrap();
        held.execute(
            "SELECT 1 FROM flow_runs WHERE run_id=$1 FOR UPDATE",
            &[&run],
        )
        .await
        .unwrap();
        // The engine waits for locks of its own, so only this one counts.
        let holder: i32 = held
            .query_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap()
            .get(0);
        self.engine.sweep().await.unwrap();
        let held_up = "SELECT count(*) FROM pg_stat_activity
             WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid))";
        let began = Instant::now();
        while self
            .db
            .query_one(held_up, &[&holder])
            .await
            .unwrap()
            .get::<_, i64>(0)
            == 0
        {
            assert!(began.elapsed() < StdDuration::from_secs(5));
            sleep(StdDuration::from_millis(20)).await;
        }
        let (stopped, ()) = tokio::join!(self.engine.stop(), async {
            sleep(StdDuration::from_millis(500)).await;
            held.rollback().await.unwrap();
        });
        stopped.unwrap();
        assert_eq!(self.messages(run, "ActivityCompleted").await, 1);
        assert_eq!(self.owner.modes(run), [Mode::Dispatch, Mode::Lookup]);
        self.status(run).await.check_expected_at.unwrap()
    }

    /// The desk has its answer. Start the worker at this time and return the
    /// time at which it asks the desk.
    async fn start_at(&mut self, run: Uuid, at: chrono::DateTime<Utc>) -> chrono::DateTime<Utc> {
        self.owner.answered.store(true, Ordering::SeqCst);
        sleep((at - Utc::now()).to_std().unwrap()).await;
        self.engine = Self::engine(&self.flow).await;
        let began = Instant::now();
        while self.owner.modes(run).len() < 3 {
            let status = self.status(run).await;
            assert!(began.elapsed() < LIMIT * 2, "{status:?}");
            sleep(StdDuration::from_millis(20)).await;
        }
        Utc::now()
    }

    /// The run goes on with the answer to one more question, in its first
    /// execution.
    async fn answered_at_once(&self, run: Uuid) {
        let end = ["blocked", "completed"];
        let status = reach(&self.flow, &self.engine, &self.caller, run, &end, 30).await;
        assert!(went_on(&status), "{status:?}");
        assert_eq!(
            self.owner.modes(run),
            [Mode::Dispatch, Mode::Lookup, Mode::Lookup]
        );
        let generation = "SELECT generation FROM flow_runs WHERE run_id=$1";
        assert_eq!(self.number(generation, run).await, 1);
    }

    /// Under load an ordinary check can add a turn to the last one.
    async fn turn_until(&self, run: Uuid, turns: i64) {
        while self.turns(run).await < turns {
            self.turn(run).await;
        }
    }

    /// Stop at this turn, for what the next one does.
    async fn turn_exactly_until(&self, run: Uuid, turns: i64) {
        self.turn_until(run, turns).await;
        assert_eq!(self.turns(run).await, turns);
    }

    /// Runs that ended two days ago one after the other. Their history is due.
    async fn ended(&self, count: usize) -> Vec<Uuid> {
        let mut runs = Vec::new();
        for key in 0..count {
            let run = self.run(&key.to_string()).await;
            command(&self.flow, &self.caller, run, Action::Cancel).await;
            runs.push(run);
        }
        let open =
            "SELECT (SELECT count(*) FROM registry_flow_engine.executions WHERE status='Running')
            +(SELECT count(*) FROM flow_runs WHERE ended_at IS NULL)
            +(SELECT count(*) FROM flow_outbox WHERE state='pending')";
        let began = Instant::now();
        while self.db.query_one(open, &[]).await.unwrap().get::<_, i64>(0) > 0 {
            self.engine.sweep().await.unwrap();
            assert!(began.elapsed() < LIMIT);
            sleep(StdDuration::from_millis(20)).await;
        }
        self.db
            .execute(
                "UPDATE flow_runs SET checked_at=checked_at-interval '2 days',
                 ended_at=clock_timestamp()-interval '2 days'
                   +array_position($1::uuid[],run_id)*interval '1 second'",
                &[&runs],
            )
            .await
            .unwrap();
        runs
    }

    /// Let the engine call the ended executions of these runs running again.
    async fn call_running(&self, runs: &[Uuid]) {
        let names: Vec<String> = runs.iter().map(Uuid::to_string).collect();
        self.db
            .execute(
                "UPDATE registry_flow_engine.executions SET status='Running',completed_at=NULL
                 WHERE instance_id=ANY($1)",
                &[&names],
            )
            .await
            .unwrap();
    }

    /// Let the engine refuse to erase the executions of these runs, each time
    /// after so many seconds.
    async fn refuse(&self, runs: &[Uuid], seconds: f64) {
        self.db
            .batch_execute(
                "CREATE TABLE public.flow_test_refused (
                   instance_id text, seconds float8, fault text DEFAULT 'refused');
                 GRANT SELECT ON public.flow_test_refused TO PUBLIC;
                 CREATE FUNCTION public.flow_test_refuse() RETURNS trigger LANGUAGE plpgsql AS
                 $$ DECLARE entry public.flow_test_refused; BEGIN
                   SELECT * INTO entry FROM public.flow_test_refused
                   WHERE instance_id=OLD.instance_id;
                   IF FOUND THEN
                     PERFORM pg_sleep(entry.seconds);
                     RAISE EXCEPTION '%', entry.fault;
                   END IF;
                   RETURN OLD;
                 END $$;
                 CREATE TRIGGER flow_test_refuse BEFORE DELETE ON registry_flow_engine.executions
                 FOR EACH ROW EXECUTE FUNCTION public.flow_test_refuse()",
            )
            .await
            .unwrap();
        let names: Vec<String> = runs.iter().map(Uuid::to_string).collect();
        self.db
            .execute(
                "INSERT INTO public.flow_test_refused(instance_id,seconds)
                 SELECT unnest($1::text[]),$2::float8",
                &[&names, &seconds],
            )
            .await
            .unwrap();
    }

    /// Sweep once and return the runs left and the steps left.
    async fn sweep(&self) -> (usize, usize) {
        let report = self.engine.sweep().await.unwrap();
        (report.kept, report.unavailable)
    }

    async fn executions(&self, run: Uuid) -> i64 {
        self.number(
            "SELECT max(execution_id) FROM registry_flow_engine.executions WHERE instance_id=$1::uuid::text",
            run,
        )
        .await
    }

    async fn measure(&self, run: Uuid, seen: &mut Size) {
        let row = self
            .db
            .query_one(
                "SELECT count(DISTINCT execution_id),count(*),coalesce(sum(octet_length(event_data)),0)::bigint,
                 (SELECT count(*) FROM flow_activity_receipts WHERE run_id=$1)
                 FROM registry_flow_engine.history WHERE instance_id=$1::uuid::text",
                &[&run],
            )
            .await
            .unwrap();
        seen.executions = seen.executions.max(row.get(0));
        seen.events = seen.events.max(row.get(1));
        seen.bytes = seen.bytes.max(row.get(2));
        seen.receipts = seen.receipts.max(row.get(3));
    }

    /// The desk answers, and the run goes on after one question.
    async fn answered(&self, run: Uuid) {
        self.owner.answered.store(true, Ordering::SeqCst);
        let event = Uuid::new_v4().to_string();
        self.flow.wake(&self.caller, run, &event).await.unwrap();
        let status = reach(
            &self.flow,
            &self.engine,
            &self.caller,
            run,
            &["blocked", "completed"],
            30,
        )
        .await;
        assert!(went_on(&status), "{status:?}");
        assert_eq!(self.owner.sends(run), 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_history_stays_bounded_over_many_checks() {
    let wait = Wait::begin().await;
    let run = wait.run("a").await;
    let mut early = Size::default();
    for _ in 0..80 {
        wait.hint(run).await;
        wait.measure(run, &mut early).await;
    }
    let mut late = Size::default();
    for _ in 0..240 {
        wait.hint(run).await;
        wait.measure(run, &mut late).await;
    }
    assert_eq!((early.executions, early.receipts), (2, 2 * TURNS));
    assert_eq!((late.executions, late.receipts), (2, 2 * TURNS));
    // A measurement can meet the last turn before or after its commit, so
    // both numbers vary a little. A growing history would be four times larger.
    assert!(late.events <= early.events + 10, "{early:?} {late:?}");
    assert!(late.events <= 300, "{late:?}");
    assert!(
        late.bytes <= early.bytes + early.bytes / 20,
        "{early:?} {late:?}"
    );
    // The first question has its entry. The next ones found nothing new, and
    // an entry for each would fill the disk.
    let entries = async |action: &str| {
        let sql = "SELECT count(*) FROM flow_audit_intents WHERE run_id=$1 AND action=$2";
        let row = wait.db.query_one(sql, &[&run, &action]).await.unwrap();
        row.get::<_, i64>(0)
    };
    assert_eq!(wait.owner.polls.load(Ordering::SeqCst), 321);
    assert_eq!(entries("owner-lookup").await, 1);
    assert_eq!(entries("owner-pending").await, 1);
    let confirmed = entries("owner-confirmed").await;
    wait.answered(run).await;
    assert!(entries("owner-confirmed").await > confirmed);
    // An activity whose receipt is gone must not start again.
    let asked = wait.owner.modes(run).len();
    assert!(matches!(
        step(&wait.flow, run, 3, false).await,
        Turn::Fenced
    ));
    assert_eq!(wait.owner.modes(run).len(), asked);
    wait.engine.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_and_a_flood_of_hints_cross_the_change_of_history() {
    let mut wait = Wait::begin().await;
    let run = wait.run("a").await;
    wait.turn_exactly_until(run, TURNS - 1).await;
    assert_eq!(wait.executions(run).await, 1);
    wait.restart().await;
    wait.turn(run).await;
    wait.restart().await;
    wait.turn_until(run, TURNS + 1).await;
    assert_eq!(wait.executions(run).await, 2);
    let numbers = "SELECT count(*)-max(invocation) FROM flow_activity_receipts WHERE run_id=$1";
    assert_eq!(wait.number(numbers, run).await, 0);

    // More hints than the engine carries into a successor.
    wait.turn_exactly_until(run, 2 * TURNS - 1).await;
    wait.engine.stop().await.unwrap();
    for _ in 0..150 {
        let event = Uuid::new_v4().to_string();
        wait.flow.wake(&wait.caller, run, &event).await.unwrap();
    }
    wait.engine = Wait::engine(&wait.flow).await;
    let waiting = "SELECT count(*) FROM flow_outbox WHERE run_id=$1 AND state='pending'";
    let began = Instant::now();
    while wait.number(waiting, run).await > 0 {
        wait.engine.sweep().await.unwrap();
        assert!(began.elapsed() < LIMIT);
    }
    wait.answered(run).await;
    assert!(wait.executions(run).await > 2);
    wait.engine.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_ends_at_every_place_around_the_change_of_history() {
    let wait = Wait::begin().await;
    let mut histories = std::collections::BTreeSet::new();
    for turns in TURNS - 5..=TURNS + 2 {
        let run = wait.run(&turns.to_string()).await;
        wait.turn_exactly_until(run, turns).await;
        command(&wait.flow, &wait.caller, run, Action::Cancel).await;
        let began = Instant::now();
        let status = loop {
            wait.engine.sweep().await.unwrap();
            let status = wait.status(run).await;
            if status.receipt.is_some() {
                break status;
            }
            assert!(began.elapsed() < LIMIT, "{turns}: {status:?}");
            sleep(StdDuration::from_millis(20)).await;
        };
        assert_eq!(status.state, "cancelled", "{turns}");
        assert_eq!(
            wait.owner.modes(run),
            [Mode::Dispatch, Mode::Lookup, Mode::Close]
        );
        histories.insert(wait.executions(run).await);
    }
    assert_eq!(histories, [1, 2].into());
    wait.engine.stop().await.unwrap();
}

/// A fault that the engine does not repeat can meet the change of history
/// itself. The run then goes on in one new execution.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_change_of_history_continues_the_run() {
    let wait = Wait::begin().await;
    for (key, fault) in [
        ("ended", "PERFORM pg_terminate_backend(pg_backend_pid())"),
        ("refused", "RAISE EXCEPTION 'refused'"),
    ] {
        let run = wait.run(key).await;
        wait.turn_exactly_until(run, TURNS - 1).await;
        // The sequence keeps its value when the failed commit is undone.
        wait.db
            .batch_execute(&format!(
                "CREATE SEQUENCE public.flow_test_{key};
                CREATE FUNCTION public.flow_test_{key}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
                  IF NEW.instance_id='{run}' AND NEW.status='ContinuedAsNew'
                    AND nextval('public.flow_test_{key}')=1 THEN {fault}; END IF; RETURN NEW; END $$;
                CREATE TRIGGER flow_test_{key} BEFORE UPDATE ON registry_flow_engine.executions
                  FOR EACH ROW EXECUTE FUNCTION public.flow_test_{key}()"
            ))
            .await
            .unwrap();
        let hits =
            format!("SELECT last_value FROM public.flow_test_{key} WHERE $1::uuid IS NOT NULL");
        let part = format!("wake:1:{}", Uuid::new_v4());
        let mut client = wait.flow.db.client().await.unwrap();
        let tx = client.transaction().await.unwrap();
        intent(&tx, run, &part).await.unwrap();
        tx.commit().await.unwrap();
        drop(client);
        let began = Instant::now();
        while wait.turns(run).await < TURNS || wait.status(run).await.state != "waiting" {
            wait.engine.sweep().await.unwrap();
            assert!(began.elapsed() < LIMIT);
            sleep(StdDuration::from_millis(50)).await;
        }
        assert!(wait.number(&hits, run).await >= 1);
        wait.owner.answered.store(false, Ordering::SeqCst);
        // The engine holds a lost instance for a while before it repeats it.
        sleep(StdDuration::from_secs(5)).await;
        wait.answered(run).await;
        assert!(wait.status(run).await.receipt.is_none());
        wait.owner.answered.store(false, Ordering::SeqCst);
    }
    wait.engine.stop().await.unwrap();
}

/// The first request got no reply. It is looked up in every history and
/// never sent again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_reply_crosses_the_change_of_history() {
    let wait = Wait::with(Desk {
        hang: true,
        ..Desk::default()
    })
    .await;
    wait.owner.lost_lookups.store(1_000_000, Ordering::SeqCst);
    let run = wait.run_with("a", "blocked").await;
    wait.turn_until(run, TURNS + 2).await;
    assert_eq!(wait.executions(run).await, 2);
    assert_eq!(wait.owner.sends(run), 1);
    let phase = "SELECT count(*) FROM flow_effects WHERE run_id=$1 AND phase='unknown'";
    assert_eq!(wait.number(phase, run).await, 1);
    wait.owner.lost_lookups.store(0, Ordering::SeqCst);
    wait.owner.found.store(true, Ordering::SeqCst);
    command(&wait.flow, &wait.caller, run, Action::Reconcile).await;
    // The desk knows the question, so the next look is an hour away again.
    let accepted = "SELECT count(*) FROM flow_effects WHERE run_id=$1 AND phase='accepted'
        AND leased_until IS NULL";
    let began = Instant::now();
    while wait.number(accepted, run).await == 0 {
        wait.engine.sweep().await.unwrap();
        assert!(began.elapsed() < LIMIT);
        sleep(StdDuration::from_millis(50)).await;
    }
    wait.answered(run).await;
    wait.engine.stop().await.unwrap();
}

/// The procedure waits 14 days for its own timer. A new history keeps the
/// appointment, and retention later removes every history of the run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_appointment_crosses_the_change_and_retention_removes_every_history() {
    let wait = Wait::begin().await;
    let run = wait.run("a").await;
    wait.answered(run).await;
    let due = wait.status(run).await.check_expected_at.unwrap();
    // The histories that a change could not remove stay for the next one.
    wait.db
        .batch_execute(
            "CREATE FUNCTION public.flow_test_keep() RETURNS trigger LANGUAGE plpgsql AS
             $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
             CREATE TRIGGER flow_test_keep BEFORE DELETE ON registry_flow_engine.executions
             FOR EACH ROW EXECUTE FUNCTION public.flow_test_keep()",
        )
        .await
        .unwrap();
    wait.turn_until(run, 3 * TURNS + 1).await;
    let kept =
        "SELECT count(*) FROM registry_flow_engine.executions WHERE instance_id=$1::uuid::text";
    assert_eq!(wait.number(kept, run).await, 4);
    let status = wait.status(run).await;
    assert_eq!(status.state, "waiting");
    let moved = status.check_expected_at.unwrap() - due;
    assert!(moved.num_milliseconds().abs() < 1000, "{moved}");
    wait.db
        .batch_execute("DROP TRIGGER flow_test_keep ON registry_flow_engine.executions")
        .await
        .unwrap();
    wait.turn_until(run, 4 * TURNS + 1).await;
    assert_eq!(wait.number(kept, run).await, 2);

    command(&wait.flow, &wait.caller, run, Action::Cancel).await;
    let began = Instant::now();
    while wait.status(run).await.receipt.is_none() {
        wait.engine.sweep().await.unwrap();
        assert!(began.elapsed() < LIMIT);
        sleep(StdDuration::from_millis(20)).await;
    }
    wait.db
        .execute(
            "UPDATE flow_runs SET ended_at=ended_at-interval '2 days',
             checked_at=checked_at-interval '2 days' WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap();
    let left = "SELECT (SELECT count(*) FROM registry_flow_engine.history WHERE instance_id=$1::uuid::text)
        +(SELECT count(*) FROM registry_flow_engine.executions WHERE instance_id=$1::uuid::text)
        +(SELECT count(*) FROM flow_activity_receipts WHERE run_id=$1)";
    let began = Instant::now();
    while wait.number(left, run).await > 0 {
        wait.engine.sweep().await.unwrap();
        assert!(began.elapsed() < LIMIT);
        sleep(StdDuration::from_millis(50)).await;
    }
    wait.engine.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wait_that_ends_during_a_stop_ends_with_the_next_start() {
    let mut wait = Wait::every(30, Desk::default()).await;
    let run = wait.run("a").await;
    let due = wait.stop_before_the_timer(run).await;
    let start = due + Duration::seconds(3);
    let asked = wait.start_at(run, start).await;
    assert!(asked < start + Duration::seconds(10), "{start} {asked}");
    wait.answered_at_once(run).await;
    wait.engine.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wait_that_goes_on_after_a_stop_ends_at_its_time() {
    let mut wait = Wait::every(30, Desk::default()).await;
    let run = wait.run("a").await;
    let due = wait.stop_before_the_timer(run).await;
    let asked = wait.start_at(run, due - Duration::seconds(8)).await;
    assert!(
        due - Duration::seconds(1) < asked && asked < due + Duration::seconds(6),
        "{due} {asked}"
    );
    wait.answered_at_once(run).await;
    wait.engine.stop().await.unwrap();
}

/// The desk answers for 45 seconds. A wait of 30 seconds from the start on
/// would end after that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_during_a_wait_leaves_time_for_the_answer() {
    let desk_of = Desk::default();
    desk_of.available_seconds.store(45, Ordering::SeqCst);
    let mut wait = Wait::every(30, desk_of).await;
    let run = wait.run("a").await;
    let due = wait.stop_before_the_timer(run).await;
    wait.start_at(run, due + Duration::seconds(3)).await;
    wait.answered_at_once(run).await;
    wait.engine.stop().await.unwrap();
}

/// The engine calls the 16 runs that ended first running for good. The run
/// that ended after them is erased all the same, and so is one of the 16 as
/// soon as the engine lets it go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ended_runs_that_the_engine_calls_running_keep_no_other_history_from_erasure() {
    let wait = Wait::begin().await;
    let runs = wait.ended(17).await;
    let healthy = runs[16];
    wait.call_running(&runs[..16]).await;
    let began = Instant::now();
    while wait.number(ERASED, healthy).await == 0 {
        assert_eq!(wait.engine.sweep().await.unwrap().unavailable, 0);
        assert!(began.elapsed() < LIMIT);
    }
    let report = wait.engine.sweep().await.unwrap();
    assert_eq!((report.kept, report.unavailable), (16, 0));
    for run in &runs[..16] {
        assert_eq!(wait.number(ERASED, *run).await, 0);
        assert_eq!(wait.executions(*run).await, 1);
    }

    wait.db
        .execute(
            "UPDATE registry_flow_engine.executions SET status='Completed',
             completed_at=clock_timestamp() WHERE instance_id=$1",
            &[&runs[0].to_string()],
        )
        .await
        .unwrap();
    let report = wait.engine.sweep().await.unwrap();
    assert_eq!((report.kept, report.unavailable), (15, 0));
    assert_eq!(wait.number(ERASED, runs[0]).await, 1);
    wait.engine.stop().await.unwrap();
}

/// The engine refuses to erase one run each time. The run behind it has its
/// turn. As long as the engine refuses every run, none is singled out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_history_that_cannot_be_erased_keeps_no_other_from_erasure() {
    let wait = Wait::begin().await;
    let runs = wait.ended(2).await;
    wait.refuse(&runs, 0.0).await;
    assert_eq!(wait.sweep().await, (0, 1));

    let accept = "DELETE FROM public.flow_test_refused WHERE instance_id=$1";
    let name = runs[1].to_string();
    wait.db.execute(accept, &[&name]).await.unwrap();
    assert_eq!(wait.sweep().await, (1, 0));
    assert_eq!(wait.number(ERASED, runs[0]).await, 0);
    assert_eq!(wait.number(ERASED, runs[1]).await, 1);
    // The log has named the run, so alone in its pass it is no new failure.
    assert_eq!(wait.sweep().await, (1, 0));

    let name = runs[0].to_string();
    wait.db.execute(accept, &[&name]).await.unwrap();
    assert_eq!(wait.sweep().await, (0, 0));
    assert_eq!(wait.number(ERASED, runs[0]).await, 1);
    wait.engine.stop().await.unwrap();
}

/// A fault of the database can say "not found", and so does the engine for a
/// history that is gone. Only the second one is erased.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fault_that_sounds_like_a_missing_history_erases_nothing() {
    let wait = Wait::begin().await;
    let runs = wait.ended(2).await;
    wait.refuse(&runs[..1], 0.0).await;
    wait.db
        .batch_execute("UPDATE public.flow_test_refused SET fault='Tenant or user not found'")
        .await
        .unwrap();
    let name = runs[1].to_string();
    let gone = "SELECT * FROM registry_flow_engine.delete_instances_atomic(ARRAY[$1],false)";
    wait.db.execute(gone, &[&name]).await.unwrap();
    assert_eq!(wait.sweep().await, (1, 0));
    assert_eq!(wait.number(ERASED, runs[0]).await, 0);
    assert_eq!(wait.number(ERASED, runs[1]).await, 1);
    assert_eq!(wait.executions(runs[0]).await, 1);

    wait.db
        .batch_execute("DELETE FROM public.flow_test_refused")
        .await
        .unwrap();
    assert_eq!(wait.sweep().await, (0, 0));
    assert_eq!(wait.number(ERASED, runs[0]).await, 1);
    wait.engine.stop().await.unwrap();
}

/// Three erasures that fail slowly end the pass. The run behind them has its
/// turn in the next one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_that_erased_no_history_gives_the_next_run_its_turn() {
    let wait = Wait::begin().await;
    let runs = wait.ended(4).await;
    wait.refuse(&runs[..3], 10.5).await;
    assert_eq!(wait.sweep().await, (0, 1));
    assert_eq!(wait.number(ERASED, runs[3]).await, 0);
    wait.db
        .batch_execute("UPDATE public.flow_test_refused SET seconds=0")
        .await
        .unwrap();
    assert_eq!(wait.sweep().await, (3, 0));
    assert_eq!(wait.number(ERASED, runs[3]).await, 1);
    wait.engine.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_that_another_process_erased_is_no_longer_counted() {
    let wait = Wait::begin().await;
    let runs = wait.ended(2).await;
    wait.call_running(&runs).await;
    assert_eq!(wait.sweep().await, (2, 0));
    wait.db
        .execute(
            "UPDATE flow_runs SET history_erased_at=clock_timestamp() WHERE run_id=$1",
            &[&runs[0]],
        )
        .await
        .unwrap();
    assert_eq!(wait.sweep().await, (1, 0));
    wait.engine.stop().await.unwrap();
}

/// The desk was asked before it knew the answer, and its hint arrived while
/// that check was still running.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hint_during_a_running_check_makes_the_next_check_due() {
    let wait = Wait::begin().await;
    let run = wait.run("a").await;
    wait.owner.pause_lookup.store(true, Ordering::SeqCst);
    wait.flow.wake(&wait.caller, run, "first").await.unwrap();
    wait.engine.sweep().await.unwrap();
    tokio::time::timeout(LIMIT, wait.owner.in_flight.notified())
        .await
        .unwrap();
    // The desk has read its record for this check, and the check has not
    // committed yet. Its own appointment is an hour away.
    let leased =
        "SELECT count(*) FROM flow_effects WHERE run_id=$1 AND leased_until>clock_timestamp()";
    assert_eq!(wait.number(leased, run).await, 1);
    wait.owner.answered.store(true, Ordering::SeqCst);
    wait.flow.wake(&wait.caller, run, "second").await.unwrap();
    wait.engine.sweep().await.unwrap();
    assert_eq!(wait.number(leased, run).await, 1);
    wait.owner.release.notify_one();
    let status = reach(
        &wait.flow,
        &wait.engine,
        &wait.caller,
        run,
        &["blocked", "completed"],
        20,
    )
    .await;
    assert!(went_on(&status), "{status:?}");
    assert_eq!(
        wait.owner.modes(run),
        [Mode::Dispatch, Mode::Lookup, Mode::Lookup, Mode::Lookup]
    );
    wait.engine.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sweep_over_two_hundred_long_histories_takes_less_than_a_second() {
    const RUNS: i64 = 200;
    let wait = Wait::begin().await;
    for key in 0..RUNS {
        admit(&wait.flow, &wait.caller, &key.to_string(), "clear").await;
    }
    accepted(&wait.flow, &wait.engine, RUNS).await;
    // Fill each history up to the size of a full one and its predecessor. The
    // next check is an hour away, so nothing replays the copies.
    wait.db
        .batch_execute(
            "INSERT INTO registry_flow_engine.history
               (instance_id,execution_id,event_id,event_type,event_data,created_at)
             SELECT instance_id,execution_id,event_id+1000*n,event_type,event_data,created_at
             FROM registry_flow_engine.history, generate_series(1,40) n",
        )
        .await
        .unwrap();
    let events: i64 = wait
        .db
        .query_one("SELECT count(*) FROM registry_flow_engine.history", &[])
        .await
        .unwrap()
        .get(0);
    assert!(events >= RUNS * 270, "{events}");
    while wait.engine.sweep().await.unwrap().audit_exported > 0 {}
    let mut fastest = LIMIT;
    for _ in 0..5 {
        let began = Instant::now();
        let report = wait.engine.sweep().await.unwrap();
        fastest = fastest.min(began.elapsed());
        assert_eq!(
            (report.replaced, report.interrupted, report.unavailable),
            (0, 0, 0)
        );
    }
    println!("{RUNS} runs with {events} events: {fastest:?} for each sweep");
    assert!(fastest < StdDuration::from_secs(1), "{fastest:?}");
    wait.engine.stop().await.unwrap();
}

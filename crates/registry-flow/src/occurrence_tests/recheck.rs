// SPDX-License-Identifier: Apache-2.0
//! While an office decides, the record it decides about is read again. Each
//! test requires its own empty disposable PostgreSQL ledger.
use super::*;
use std::sync::Mutex;
use uuid::Uuid;

#[path = "../../../registry-flow-core/tests/support/recheck.rs"]
mod support;

const READ: &str = "office.read";
const REVIEW: &str = "office.review";

/// The register and the office of one run.
#[derive(Default)]
struct Desk {
    /// The state of the record, or no clear answer.
    record: Mutex<Option<&'static str>>,
    /// The access to the register that this host has now.
    revoked: Mutex<bool>,
    /// The observation instead of an answer about the record.
    unclear: Mutex<bool>,
    decision: Mutex<Option<&'static str>>,
    /// The next close is done, and its reply is lost with the worker.
    lose_close: Mutex<bool>,
    lost: tokio::sync::Notify,
    calls: Mutex<Vec<(String, Mode, String)>>,
}

impl Desk {
    fn new() -> Arc<Self> {
        let desk = Self::default();
        *desk.record.lock().unwrap() = Some("current");
        Arc::new(desk)
    }
    fn now(&self, state: Option<&'static str>) {
        *self.record.lock().unwrap() = state;
    }
    fn decides(&self, outcome: &'static str) {
        *self.decision.lock().unwrap() = Some(outcome);
    }
    fn count(&self, operation: &str, mode: Mode) -> usize {
        self.keys(operation, mode).len()
    }
    fn keys(&self, operation: &str, mode: Mode) -> Vec<String> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(o, m, _)| o == operation && *m == mode)
            .map(|(_, _, key)| key.clone())
            .collect()
    }
}

#[async_trait]
impl Owner for Desk {
    async fn access(&self, r: &Invocation) -> Result<()> {
        if r.operation == READ && *self.revoked.lock().unwrap() {
            return Err(Error::Denied);
        }
        Ok(())
    }

    async fn permits(&self, _: &Invocation) -> bool {
        true
    }

    async fn observe(&self, r: &Invocation, mode: Mode, _: Option<&Acceptance>) -> Observation {
        self.calls
            .lock()
            .unwrap()
            .push((r.operation.clone(), mode, r.operation_key.clone()));
        if r.operation == READ {
            assert_eq!(mode, Mode::Dispatch);
            // A host answers so when the record is hidden from it.
            if *self.unclear.lock().unwrap() {
                return Observation::Denied;
            }
            return match *self.record.lock().unwrap() {
                Some(state) => Observation::Confirmed {
                    output: json!({"record":r.call["values"]["record"],"status":"found","state":state}),
                    evidence: json!({"synthetic":true}),
                    completed_at: None,
                },
                None => Observation::Unknown,
            };
        }
        assert_eq!(r.operation, REVIEW);
        let decided = *self.decision.lock().unwrap();
        let now = Utc::now();
        match (mode, decided) {
            (Mode::Dispatch, _) => Observation::Accepted(Acceptance {
                binding: json!({"id":"case"}),
                created_at: now,
                due_at: None,
                available_until: now + Duration::hours(1),
            }),
            (_, Some(outcome)) => Observation::Confirmed {
                output: json!({"status":outcome}),
                evidence: json!({"outcome":outcome}),
                completed_at: Some(now),
            },
            (Mode::Close, None) => {
                if std::mem::take(&mut *self.lose_close.lock().unwrap()) {
                    self.lost.notify_one();
                    return std::future::pending().await;
                }
                Observation::Closed {
                    evidence: json!({"result":"cancelled"}),
                }
            }
            _ => Observation::Pending,
        }
    }
}

struct Case {
    flow: Flow,
    caller: Principal,
    run: Uuid,
    turn: i64,
    desk: Arc<Desk>,
    ledger: deadpool_postgres::Object,
    _dir: tempfile::TempDir,
}

impl Case {
    /// A run whose office works and whose record was read twice.
    async fn waiting() -> Self {
        Self::with(&support::two_events()).await
    }

    async fn with(events: &str) -> Self {
        let desk = Desk::new();
        let read = Binding {
            destination: "desk.cases".into(),
            audience: "desk".into(),
            role: "worker".into(),
            kind: Kind::Read,
            owner_expiry: false,
            maximum_attempts: 2,
            retry_delay_seconds: 2,
            attempt_timeout_milliseconds: 10_000,
            recovery_seconds: 3600,
            receipt_seconds: 7200,
            business_uniqueness: false,
        };
        let review = Binding {
            kind: Kind::Review,
            business_uniqueness: true,
            ..read.clone()
        };
        let (flow, caller, dir) = bound_fixture(
            desk.clone(),
            support::project(events),
            "intake",
            &[(READ, read), (REVIEW, review)],
        )
        .await;
        let run = flow
            .admit(&caller, "case", "case-1", json!({"record":"case-1"}), None)
            .await
            .unwrap()
            .run;
        let ledger = flow.db.protected_session().await.unwrap();
        let mut case = Self {
            flow,
            caller,
            run,
            turn: 0,
            desk,
            ledger,
            _dir: dir,
        };
        assert!(matches!(case.work().await, Turn::Wait(1..=30_000)));
        assert_eq!(case.desk.count(REVIEW, Mode::Dispatch), 1);
        assert_eq!(case.desk.count(READ, Mode::Dispatch), 2);
        case
    }

    /// Work until the run has to wait, blocks or ends.
    async fn work(&mut self) -> Turn {
        for _ in 0..20 {
            self.turn += 1;
            match step(&self.flow, self.run, self.turn, false).await {
                Turn::Continue => {}
                turn => return turn,
            }
        }
        panic!("the run neither waits nor ends")
    }

    /// Make the next look at this operation due now.
    async fn due(&self, operation: &str) {
        let changed = self
            .ledger
            .execute(
                "UPDATE flow_effects SET next_check=clock_timestamp() WHERE run_id=$1
                 AND request->>'operation'=$2 AND disposition IS NULL AND next_check IS NOT NULL",
                &[&self.run, &operation],
            )
            .await
            .unwrap();
        assert_eq!(changed, 1);
    }

    async fn look(&mut self) -> Turn {
        self.due(READ).await;
        self.work().await
    }

    async fn ends_with(&mut self, outcome: &str) {
        self.turn += 1;
        assert!(matches!(
            step(&self.flow, self.run, self.turn, true).await,
            Turn::Done(_)
        ));
        let status = self.flow.status(&self.caller, self.run).await.unwrap();
        assert_eq!(status.outcome.as_deref(), Some(outcome));
        // The stored work agrees with the state of the run.
        assert!(self.flow.db.inspect().await.unwrap().blocked.is_empty());
    }

    async fn recorded(&self, action: &str) -> Vec<Value> {
        self.ledger
            .query(
                "SELECT detail FROM flow_audit_intents WHERE run_id=$1 AND action=$2",
                &[&self.run, &action],
            )
            .await
            .unwrap()
            .iter()
            .map(|row| row.get(0))
            .collect()
    }

    async fn disposition(&self) -> Option<String> {
        self.ledger
            .query_one(
                "SELECT disposition FROM flow_effects WHERE run_id=$1 AND request->>'operation'=$2",
                &[&self.run, &REVIEW],
            )
            .await
            .unwrap()
            .get(0)
    }

    /// The review is open, and the run waits for it without a hold.
    async fn still_open(&self, reason: Option<&str>) {
        let status = self.flow.status(&self.caller, self.run).await.unwrap();
        assert_eq!(status.state, "waiting");
        assert_eq!(status.waiting_for.as_deref(), Some("office"));
        assert_eq!(status.reason.as_deref(), reason);
        assert_eq!(self.disposition().await, None);
        assert_eq!(self.desk.count(REVIEW, Mode::Close), 0);
    }
}

#[tokio::test]
async fn a_withdrawn_record_closes_the_case_and_takes_its_path_once() {
    let mut case = Case::waiting().await;
    assert!(matches!(case.look().await, Turn::Wait(_)));
    case.still_open(None).await;
    case.desk.now(Some("withdrawn"));
    assert!(matches!(case.look().await, Turn::Finalize));
    case.ends_with("withdrawn_end").await;
    assert_eq!(case.desk.count(REVIEW, Mode::Close), 1);
    assert_eq!(case.disposition().await.as_deref(), Some("closed"));
    // The record of the run names the answer and that it counted.
    let answered = case.recorded("event-answered").await;
    let taken = case.recorded("event-taken").await;
    assert_eq!((answered.len(), taken.len()), (1, 1));
    assert_eq!(answered[0]["event"], "withdrawn");
    assert_eq!(taken[0]["event"], "withdrawn");
    assert_ne!(answered[0]["key"], taken[0]["key"]);
    assert!(case.recorded("event-not-taken").await.is_empty());
}

#[tokio::test]
async fn a_decision_that_came_first_counts_and_both_are_recorded() {
    let mut case = Case::waiting().await;
    // The officer decides while the withdrawal is read.
    case.desk.now(Some("withdrawn"));
    case.desk.decides("approved");
    assert!(matches!(case.look().await, Turn::Finalize));
    case.ends_with("approved").await;
    assert_eq!(case.disposition().await.as_deref(), Some("committed"));
    assert_eq!(case.recorded("event-answered").await.len(), 1);
    let refused = case.recorded("event-not-taken").await;
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0]["event"], "withdrawn");
    assert!(case.recorded("event-taken").await.is_empty());
}

#[tokio::test]
async fn no_clear_answer_leaves_the_case_open_and_says_why() {
    let mut case = Case::waiting().await;
    case.desk.now(None);
    assert!(matches!(case.look().await, Turn::Wait(_)));
    case.still_open(Some("owner-unavailable")).await;
    // An operator also sees which connection gives no answer, and since when.
    let operator = Principal {
        subject: "synthetic-supervisor".into(),
        role: "operator".into(),
        permissions: vec![Permission::ReadAll],
    };
    let inspected = case.flow.status(&operator, case.run).await.unwrap();
    let unanswered = inspected.occurrences.unwrap().unanswered;
    assert_eq!(unanswered.keys().collect::<Vec<_>>(), ["office"]);
    assert!(unanswered["office"] <= Utc::now());
    // The record is hidden, which is no statement that it was withdrawn.
    *case.desk.unclear.lock().unwrap() = true;
    assert!(matches!(case.look().await, Turn::Wait(_)));
    case.still_open(Some("authority-denied")).await;
    // The register answers again, and the reason is gone.
    *case.desk.unclear.lock().unwrap() = false;
    case.desk.now(Some("current"));
    assert!(matches!(case.look().await, Turn::Wait(_)));
    case.still_open(None).await;
    assert!(case.recorded("event-answered").await.is_empty());
    case.desk.decides("rejected");
    case.due(REVIEW).await;
    assert!(matches!(case.work().await, Turn::Finalize));
    case.ends_with("rejected").await;
}

#[tokio::test]
async fn a_revoked_access_ends_no_wait_even_if_the_record_was_withdrawn() {
    let mut case = Case::waiting().await;
    case.desk.now(Some("withdrawn"));
    *case.desk.revoked.lock().unwrap() = true;
    let before = case.desk.count(READ, Mode::Dispatch);
    assert!(matches!(case.look().await, Turn::Wait(_)));
    // The access of this moment counts, not the one of the first read.
    assert_eq!(case.desk.count(READ, Mode::Dispatch), before);
    case.still_open(Some("authority-denied")).await;
    *case.desk.revoked.lock().unwrap() = false;
    assert!(matches!(case.look().await, Turn::Finalize));
    case.ends_with("withdrawn_end").await;
}

#[tokio::test]
async fn many_looks_use_up_no_attempt_and_leave_the_deadline_of_the_run() {
    let mut case = Case::waiting().await;
    let deadline: chrono::DateTime<Utc> = case
        .ledger
        .query_one(
            "SELECT deadline FROM flow_execution WHERE run_id=$1",
            &[&case.run],
        )
        .await
        .unwrap()
        .get(0);
    for _ in 0..5 {
        assert!(matches!(case.look().await, Turn::Wait(_)));
    }
    case.still_open(None).await;
    assert_eq!(case.desk.count(READ, Mode::Dispatch), 7);
    // Every look asks under the same key, the first read under its own.
    let keys = case.desk.keys(READ, Mode::Dispatch);
    assert_ne!(keys[0], keys[1]);
    assert!(keys[1..].iter().all(|key| *key == keys[1]));
    let rows = case
        .ledger
        .query(
            "SELECT request->>'operation',attempts,recovery_until,next_check-clock_timestamp()>interval '4 minutes'
             FROM flow_effects WHERE run_id=$1 AND disposition IS NULL ORDER BY 1",
            &[&case.run],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].get::<_, &str>(0), READ);
    assert_eq!(rows[0].get::<_, i16>(1), 0);
    assert_eq!(
        rows[0]
            .get::<_, chrono::DateTime<Utc>>(2)
            .timestamp_millis(),
        deadline.timestamp_millis()
    );
    assert!(rows[0].get::<_, bool>(3), "the time that the author set");
    assert_eq!(rows[1].get::<_, i16>(1), 1, "one attempt of the office");
}

#[tokio::test]
async fn a_long_wait_keeps_the_pace_that_the_author_set() {
    let events = support::event("withdrawn", r#"filing.state = "withdrawn""#, Some("PT20S"));
    let mut case = Case::with(&events).await;
    case.ledger
        .execute(
            "UPDATE flow_effects SET reserved_at=reserved_at-interval '1 hour' WHERE run_id=$1",
            &[&case.run],
        )
        .await
        .unwrap();
    assert!(matches!(case.look().await, Turn::Wait(_)));
    let soon: bool = case
        .ledger
        .query_one(
            "SELECT next_check<=clock_timestamp()+interval '25 seconds' FROM flow_effects
             WHERE run_id=$1 AND request->>'operation'=$2 AND disposition IS NULL",
            &[&case.run, &READ],
        )
        .await
        .unwrap()
        .get(0);
    assert!(soon, "at most a quarter more than the author set");
}

#[tokio::test]
async fn a_close_whose_reply_was_lost_is_repeated_with_the_same_key() {
    let mut case = Case::waiting().await;
    case.desk.now(Some("replaced"));
    *case.desk.lose_close.lock().unwrap() = true;
    case.due(READ).await;
    let desk = case.desk.clone();
    tokio::select! {
        _ = case.work() => panic!("the worker was lost during the close"),
        _ = desk.lost.notified() => {}
    }
    // Another worker takes over when the lease has ended.
    case.ledger
        .execute(
            "UPDATE flow_effects SET leased_until=clock_timestamp(),next_check=clock_timestamp()
             WHERE run_id=$1 AND leased_until IS NOT NULL",
            &[&case.run],
        )
        .await
        .unwrap();
    assert!(matches!(case.work().await, Turn::Finalize));
    case.ends_with("replaced_end").await;
    let closes = case.desk.keys(REVIEW, Mode::Close);
    assert_eq!(closes.len(), 2);
    assert_eq!(closes[0], closes[1]);
    assert_eq!(case.desk.count(REVIEW, Mode::Dispatch), 1);
    assert_eq!(case.recorded("event-taken").await.len(), 1);
}

#[tokio::test]
async fn a_stopped_run_takes_no_event() {
    let mut case = Case::waiting().await;
    case.desk.now(Some("withdrawn"));
    command(&case.flow, &case.caller, case.run, Action::Cancel).await;
    assert!(matches!(case.work().await, Turn::Finalize));
    case.ends_with("cancelled").await;
    assert_eq!(case.desk.count(READ, Mode::Dispatch), 2, "no further look");
    assert_eq!(case.desk.count(REVIEW, Mode::Close), 1);
    assert!(case.recorded("event-taken").await.is_empty());
}

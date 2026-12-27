// SPDX-License-Identifier: Apache-2.0
//! IT declared that an outside service does the work once for one key. Then a
//! command whose result is unknown goes out again by itself, with the same key
//! and the same content, until the time that the service recognises the key is
//! nearly over. After that, and without the word, a person decides.
use std::{collections::VecDeque, ops::RangeInclusive};

use chrono::{DateTime, TimeDelta, Utc};
use registry_coordinator::{
    protocol::{AttemptCaller, ReadyCall},
    reason::{CoordinatorReason, CoordinatorReasonCode, OperatorReference},
    runtime::ConnectionConfig,
    store::Actor,
};

use super::{
    sent_record::{replace_sent_record, sent_record},
    *,
};

const DUE_AGAIN: &str = "UPDATE {schema}.jobs SET next_attempt_at=clock_timestamp()-interval '1 second' WHERE state='pending'";
/// The worker of the last send was killed before it saved an answer.
const KILLED_AFTER_THE_SEND: &str = "UPDATE {schema}.jobs SET state='leased',next_attempt_at=NULL,attempt_started_at=clock_timestamp()-interval '60 seconds',lease_expires_at=clock_timestamp()-interval '1 second',lease_token=gen_random_uuid() WHERE state='pending'";

/// Makes one answer.
type Answer = fn() -> CallOutcome;
/// Makes the answer to the attempt with this number.
type Later = fn(usize) -> CallOutcome;

/// Gives its answers in order and keeps what it was asked.
struct Script {
    answers: Mutex<VecDeque<CallOutcome>>,
    sent: Mutex<Vec<(String, Value)>>,
    /// Who signs in for the next call.
    caller: Mutex<Option<[u8; 32]>>,
}

#[async_trait]
impl AdapterSet for Script {
    fn binding_digest(&self) -> &str {
        BINDING
    }

    async fn ready_call<'a>(
        &'a self,
        request: &'a CallRequest,
        _: Option<&'a [u8]>,
        _: bool,
        _: AttemptCaller<'a>,
    ) -> Result<ReadyCall<'a>, CallOutcome> {
        let caller = *self.caller.lock().unwrap();
        let call = ReadyCall::new(request.operation, Duration::ZERO, self.call(request));
        Ok(call.signed_in_as(caller))
    }

    async fn call(&self, request: &CallRequest) -> CallOutcome {
        let key = request.idempotency_key.clone().unwrap();
        self.sent.lock().unwrap().push((key, request.input.clone()));
        let answer = self.answers.lock().unwrap().pop_front();
        answer.expect("the command goes out no more often than this")
    }
}

fn uncertain(code: &str) -> CallOutcome {
    CallOutcome::Uncertain { code: code.into() }
}

/// The service answers 503, which is asked again also without the word.
fn busy() -> CallOutcome {
    CallOutcome::UncertainRetryable {
        code: "external-unavailable".into(),
        retry_after: None,
    }
}

fn not_reached() -> CallOutcome {
    CallOutcome::Retryable {
        code: "external-unavailable".into(),
        retry_after: None,
    }
}

fn rate_limited() -> CallOutcome {
    CallOutcome::Retryable {
        code: "external-rate-limited".into(),
        retry_after: None,
    }
}

/// The Transform of the fixture finds no result in this.
fn still_working() -> CallOutcome {
    CallOutcome::Success(json!({"status": 202, "body": {}}))
}

fn billed() -> CallOutcome {
    CallOutcome::Success(json!({"status": 201, "body": {"billId": "bill-001"}}))
}

struct Case {
    h: Harness,
    run: Uuid,
    script: Arc<Script>,
    /// When the worker last began to look for work.
    looked: Mutex<DateTime<Utc>>,
}

impl Case {
    async fn new(hours: Option<u32>, answers: Vec<CallOutcome>) -> Self {
        let mut h = Harness::new().await;
        declare(&mut h, hours);
        let run = h.start().await;
        let script = Arc::new(Script {
            answers: Mutex::new(answers.into()),
            sent: Mutex::default(),
            caller: Mutex::default(),
        });
        let looked = Mutex::new(Utc::now());
        Self {
            h,
            run,
            script,
            looked,
        }
    }

    /// Let the worker take what is due now.
    async fn work(&self) {
        *self.looked.lock().unwrap() = Utc::now();
        let worker = Worker::new(self.h.store.clone(), self.script.clone());
        self.h.drain(&worker).await;
    }

    /// Let the pause of the step pass, and the worker take it.
    async fn next(&self) {
        self.h.sql(DUE_AGAIN).await;
        self.work().await;
    }

    fn sent(&self) -> usize {
        self.script.sent.lock().unwrap().len()
    }

    async fn inspect(&self) -> Value {
        serde_json::to_value(self.h.store.inspect(self.run, BINDING).await.unwrap()).unwrap()
    }

    /// The step waits for its next attempt, in doubt. The pause began after the
    /// worker looked for work and before now, so the answer is its shortest and
    /// its longest possible length in seconds.
    async fn assert_goes_on(&self) -> RangeInclusive<f64> {
        let run = self.inspect().await["run"].clone();
        assert_eq!(run["state"], "running", "{run}");
        assert_eq!(run["uncertain"], true, "{run}");
        let due: DateTime<Utc> = serde_json::from_value(run["nextDueAt"].clone()).unwrap();
        let looked = *self.looked.lock().unwrap();
        (due - Utc::now()).as_seconds_f64()..=(due - looked).as_seconds_f64()
    }

    async fn assert_held(&self, code: &str) {
        let inspected = self.inspect().await;
        let run = &inspected["run"];
        assert_eq!(run["state"], "attention", "{code}: {run}");
        assert_eq!(run["uncertain"], true, "{code}: {run}");
        assert_eq!(run["failureCode"], code, "{run}");
        assert_eq!(inspected["effects"][0]["state"], "unknown", "{code}");
        assert_eq!(inspected["recovery"]["retryAllowed"], true, "{code}");
        // Nobody is told that a command that may not go can go without harm.
        if ["caller-changed", "database-changed", "repeat-too-late"].contains(&code) {
            let until = inspected["recovery"].get("repeatableUntil");
            assert_eq!(until, None, "{code}");
        }
    }

    async fn assert_billed(&self, sent: usize) {
        let run = self.inspect().await["run"].clone();
        assert_eq!(run["state"], "finished", "{run}");
        assert_eq!(run["outcome"], "billed", "{run}");
        let commands = self.script.sent.lock().unwrap();
        assert_eq!(commands.len(), sent);
        assert!(
            commands.iter().all(|command| *command == commands[0]),
            "one key and one content"
        );
    }

    async fn client(&self) -> tokio_postgres::Client {
        let (client, connection) = tokio_postgres::connect(&self.h.url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move { connection.await.unwrap() });
        client
    }

    async fn record(&self) -> Value {
        sent_record(&self.client().await, &self.h.namespace, self.run, "create")
            .await
            .unwrap()
    }

    /// Move the first send into the past.
    async fn first_sent(&self, ago: TimeDelta) {
        let mut record = self.record().await;
        record["firstSentAt"] = json!(Utc::now() - ago);
        self.replace(&record).await;
    }

    async fn replace(&self, record: &Value) {
        let client = self.client().await;
        replace_sent_record(&client, &self.h.namespace, self.run, "create", record).await;
    }
}

/// Whether a pause between these two lengths can be one of the allowed lengths.
fn allowed(pause: &RangeInclusive<f64>, lengths: RangeInclusive<f64>) -> bool {
    pause.start() <= lengths.end() && pause.end() >= lengths.start()
}

/// Serve with this word on the connection from now on, as after a restart.
fn declare(h: &mut Harness, hours: Option<u32>) {
    let mut connection = json!({
        "type": "external-http", "baseUrl": "http://127.0.0.1:9", "paths": ["bills/status"],
        "commandPath": "bills", "responseSchema": {"type": "object"}
    });
    if let Some(hours) = hours {
        connection["repeatedCommand"] = json!({
            "acknowledgement": "service-acts-once-per-key-also-while-running",
            "keyRecognizedHours": hours
        });
    }
    let connection: ConnectionConfig = serde_json::from_value(connection).unwrap();
    let connections = [("payments".to_owned(), connection)].into();
    h.store = Arc::new((*h.store).clone().with_connections(&connections));
}

/// No answer, a lost connection, a service that is still at work and a busy
/// one. The first request can still run, so the first pause is no shorter than
/// 30 seconds, and the next one can be longer.
#[tokio::test]
async fn a_command_without_a_result_goes_again_by_itself() {
    let cases: [(&str, Answer); 4] = [
        ("no answer", || uncertain("attempt-timeout")),
        ("lost", || uncertain("transport-uncertain")),
        ("still working", still_working),
        ("busy", busy),
    ];
    for (name, unclear) in cases {
        let case = Case::new(Some(24), vec![unclear(), unclear(), billed()]).await;
        case.work().await;
        let first = case.assert_goes_on().await;
        assert!(allowed(&first, 28.0..=30.5), "{name}: {first:?}");
        case.next().await;
        let second = case.assert_goes_on().await;
        assert!(allowed(&second, 28.0..=60.5), "{name}: {second:?}");
        case.next().await;
        case.assert_billed(3).await;
    }
}

#[tokio::test]
async fn without_the_word_only_a_busy_service_is_asked_again() {
    for code in ["attempt-timeout", "transport-uncertain"] {
        let case = Case::new(None, vec![uncertain(code)]).await;
        case.work().await;
        case.assert_held(code).await;
    }
    let case = Case::new(None, vec![still_working()]).await;
    case.work().await;
    case.assert_held("external-uncertain").await;

    let case = Case::new(None, vec![busy(), billed()]).await;
    case.work().await;
    let pause = case.assert_goes_on().await;
    assert!(allowed(&pause, 0.0..=1.5), "{pause:?}");
    assert!(case.record().await.get("recognized").is_none());
    case.next().await;
    case.assert_billed(2).await;
}

/// A service can keep an error under the key and then never answers otherwise.
/// An answer that nobody can read does not get better by asking.
#[tokio::test]
async fn an_answer_that_says_nothing_about_the_work_waits_for_a_person() {
    for code in [
        "external-uncertain",
        "external-redirect",
        "external-invalid-response",
        "external-response-too-large",
        "function-answer-encoded",
    ] {
        let case = Case::new(Some(24), vec![uncertain(code)]).await;
        case.work().await;
        case.assert_held(code).await;
        assert_eq!(case.sent(), 1);
    }
}

/// `failed` means that nothing happened. Neither a 429 nor a service that
/// cannot be reached says that about the first send.
#[tokio::test]
async fn a_doubt_ends_with_a_person_and_never_as_failed() {
    let cases: [(&str, Later); 4] = [
        ("external-rate-limited", |_| rate_limited()),
        ("external-unavailable", |_| not_reached()),
        ("external-unavailable", |number| match number % 2 {
            0 => rate_limited(),
            _ => not_reached(),
        }),
        ("external-uncertain", |number| {
            if number == 9 {
                uncertain("external-uncertain")
            } else {
                busy()
            }
        }),
    ];
    for (code, later) in cases {
        let mut answers = vec![uncertain("transport-uncertain")];
        answers.extend((1..10).map(later));
        let case = Case::new(Some(24), answers).await;
        case.work().await;
        for _ in 1..10 {
            case.assert_goes_on().await;
            case.next().await;
        }
        assert_eq!(case.sent(), 10);
        case.assert_held(code).await;
    }
}

/// Nine tenths of 24 hours are 21 hours and 36 minutes, from the first send.
#[tokio::test]
async fn the_time_counts_from_the_first_send() {
    for (minutes, goes) in [(21 * 60, true), (21 * 60 + 36, false), (25 * 60, false)] {
        let case = Case::new(Some(24), vec![rate_limited(), busy(), billed()]).await;
        case.work().await;
        case.next().await;
        case.assert_goes_on().await;
        case.first_sent(TimeDelta::minutes(minutes)).await;
        case.next().await;
        if goes {
            case.assert_billed(3).await;
        } else {
            assert_eq!(case.sent(), 2);
            case.assert_held("repeat-too-late").await;
        }
    }
}

/// The step does not wait for an attempt that would come too late.
#[tokio::test]
async fn a_repeat_after_the_time_is_not_planned() {
    let case = Case::new(Some(1), vec![busy(), uncertain("attempt-timeout")]).await;
    case.work().await;
    case.assert_goes_on().await;
    case.first_sent(TimeDelta::minutes(53)).await;
    case.next().await;
    assert_eq!(case.sent(), 2);
    case.assert_held("attempt-timeout").await;
}

/// The clock of the database went back behind the last send, so nobody knows
/// how old the first one is.
#[tokio::test]
async fn a_clock_that_went_back_leaves_the_command_to_a_person() {
    let case = Case::new(Some(24), vec![busy()]).await;
    case.work().await;
    let mut record = case.record().await;
    record["recognized"]["lastSentAt"] = json!(Utc::now() + TimeDelta::hours(1));
    case.replace(&record).await;
    case.next().await;
    assert_eq!(case.sent(), 1);
    case.assert_held("repeat-too-late").await;
}

/// The declaration speaks about a key. Another account can be another key to
/// the service, and another database can lack the last answer.
#[tokio::test]
async fn another_caller_or_another_database_leaves_the_command_to_a_person() {
    let case = Case::new(Some(24), vec![busy()]).await;
    *case.script.caller.lock().unwrap() = Some([1; 32]);
    case.work().await;
    *case.script.caller.lock().unwrap() = Some([2; 32]);
    case.next().await;
    assert_eq!(case.sent(), 1);
    case.assert_held("caller-changed").await;

    let case = Case::new(Some(24), vec![busy()]).await;
    case.work().await;
    let mut record = case.record().await;
    record["database"] = json!("another-database");
    case.replace(&record).await;
    case.next().await;
    assert_eq!(case.sent(), 1);
    case.assert_held("database-changed").await;
}

/// The shorter promise of the first send and of now counts, and none counts as
/// no time at all.
#[tokio::test]
async fn a_changed_word_never_makes_an_open_command_go_for_longer() {
    for (then, now, goes) in [
        (Some(24), Some(24), true),
        (Some(1), Some(24), false),
        (Some(24), Some(1), false),
        (None, Some(24), false),
        (Some(24), None, false),
        (None, None, true),
    ] {
        let mut case = Case::new(then, vec![busy(), billed()]).await;
        case.work().await;
        case.first_sent(TimeDelta::hours(2)).await;
        declare(&mut case.h, now);
        case.next().await;
        if goes {
            case.assert_billed(2).await;
        } else {
            assert_eq!(case.sent(), 1, "{then:?} {now:?}");
            case.assert_held("repeat-too-late").await;
        }
    }
}

/// A person can have asked the service. Their send goes, and what follows by
/// itself is bound to the time again.
#[tokio::test]
async fn a_person_sends_again_after_the_time_and_only_once() {
    let answers = vec![
        uncertain("external-invalid-response"),
        uncertain("attempt-timeout"),
    ];
    let case = Case::new(Some(24), answers).await;
    case.work().await;
    case.assert_held("external-invalid-response").await;
    case.first_sent(TimeDelta::hours(30)).await;
    case.h.store.retry_same(case.run, BINDING).await.unwrap();
    case.work().await;
    assert_eq!(case.sent(), 2);
    case.assert_held("attempt-timeout").await;
}

#[tokio::test]
async fn a_kill_after_the_send_leaves_only_a_declared_command_to_itself() {
    for (hours, attempt, goes) in [(Some(24), 1, true), (Some(24), 10, false), (None, 1, false)] {
        let case = Case::new(hours, vec![busy(), billed()]).await;
        case.work().await;
        case.h.sql(KILLED_AFTER_THE_SEND).await;
        let attempts = format!("UPDATE {{schema}}.jobs SET attempt={attempt}");
        case.h.sql(&attempts).await;
        case.work().await;
        assert_eq!(case.sent(), 1);
        if !goes {
            case.assert_held("lease-lapsed").await;
            continue;
        }
        // The pause is at least half of 30 seconds, and the lease came before.
        let pause = case.assert_goes_on().await;
        assert!(allowed(&pause, 13.0..=30.5), "{pause:?}");
        case.next().await;
        case.assert_billed(2).await;
        let told = case
            .client()
            .await
            .query(
                &format!(
                    "SELECT kind FROM {}.run_history WHERE step='create' AND kind LIKE 'call-%' ORDER BY seq",
                    case.h.namespace
                ),
                &[],
            )
            .await
            .unwrap();
        let told: Vec<String> = told.iter().map(|row| row.get(0)).collect();
        assert_eq!(
            told,
            ["call-sent", "call-uncertain", "call-sent", "call-accepted"]
        );
    }
}

/// Somebody cancelled the case while the worker was gone.
#[tokio::test]
async fn a_cancelled_command_does_not_go_again_by_itself() {
    let case = Case::new(Some(24), vec![busy()]).await;
    case.work().await;
    case.h.sql(KILLED_AFTER_THE_SEND).await;
    case.h
        .sql("UPDATE {schema}.runs SET cancel_requested=true")
        .await;
    case.work().await;
    case.next().await;
    assert_eq!(case.sent(), 1);
    let run = case.inspect().await["run"].clone();
    assert_eq!(run["state"], "attention", "{run}");
    assert_eq!(run["uncertain"], true, "{run}");
}

/// Neither the review of a run nor the hold ends while a command is in doubt,
/// so a repeat that is due cannot go out behind the back of a person.
#[tokio::test]
async fn a_restore_hold_stops_a_repeat_that_is_due() {
    let case = Case::new(Some(24), vec![busy()]).await;
    case.work().await;
    let operator = Actor {
        issuer: "https://issuer.example.invalid".into(),
        subject: "operator".into(),
        client_id: "institution-operator".into(),
        operator: true,
    };
    let reason = CoordinatorReason {
        reason_code: CoordinatorReasonCode::ReceiverRecovered,
        operator_reference: Some(OperatorReference::parse("synthetic-hold").unwrap()),
    };
    let store = &case.h.store;
    store.set_restore_hold(&operator, &reason).await.unwrap();
    case.next().await;
    store
        .complete_execution_recovery(&operator, &reason, true, true)
        .await
        .unwrap();
    let kept = store.release_restore_hold(&operator, &reason).await;
    assert_eq!(kept.unwrap_err().code, "restore-unresolved");
    case.next().await;
    assert_eq!(case.sent(), 1);
    let run = case.inspect().await["run"].clone();
    assert_eq!(run["uncertain"], true);
    assert_eq!(run["restoreReviewRequired"], true);
}

/// A person sees until when the same command can go without a second effect.
#[tokio::test]
async fn the_inspection_says_until_when_the_service_recognises_the_key() {
    let mut case = Case::new(Some(24), vec![uncertain("external-invalid-response")]).await;
    case.work().await;
    let first: DateTime<Utc> =
        serde_json::from_value(case.record().await["firstSentAt"].clone()).unwrap();
    for (now, minutes) in [
        (Some(24), Some(21 * 60 + 36)),
        (Some(1), Some(54)),
        (None, None),
    ] {
        declare(&mut case.h, now);
        let until = case.inspect().await["recovery"]["repeatableUntil"].clone();
        let expected = minutes.map(|minutes| first + TimeDelta::minutes(minutes));
        assert_eq!(until, json!(expected), "{now:?}");
    }
    let certain = Case::new(Some(24), vec![rate_limited()]).await;
    certain.work().await;
    assert!(certain.inspect().await["recovery"]
        .get("repeatableUntil")
        .is_none());
}

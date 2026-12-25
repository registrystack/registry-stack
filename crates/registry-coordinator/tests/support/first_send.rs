// SPDX-License-Identifier: Apache-2.0
//! A step in doubt goes out again only as the caller of its first send, and
//! only while the product keeps the key.
use super::*;
use registry_coordinator::store::ExpectedRetry;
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
    let (client, connection) = tokio_postgres::connect(&h.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move { connection.await.unwrap() });
    client
}

async fn record_of(h: &Harness, run: Uuid) -> Option<Value> {
    sent_record(&client(h).await, &h.namespace, run, "message").await
}

/// A run whose message went out once as `caller` with this outcome.
async fn sent_once(
    caller: Option<[u8; 32]>,
    outcomes: Vec<CallOutcome>,
) -> (Harness, Uuid, Arc<ReadyFirst>, Worker) {
    let (h, run) = before_a_message().await;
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
    for code in ["caller-changed", "repeat-too-late", "send-record-missing"] {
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
        if let Some(before) = before {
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
    for code in ["caller-changed", "repeat-too-late", "send-record-missing"] {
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

            if code != "repeat-too-late" {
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

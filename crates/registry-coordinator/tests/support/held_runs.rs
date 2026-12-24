// SPDX-License-Identifier: Apache-2.0
//! A run whose definition cannot be read is held. The hold has a place of its
//! own, so the run below it stays as it was.
use super::*;

const HOLD: &str = "hold_code='definition-refused',held_at=clock_timestamp()";

/// The stored run and its current step, without what a hold may write.
async fn stored(h: &Harness, run: Uuid) -> Value {
    let (client, connection) = tokio_postgres::connect(&h.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(connection);
    client
        .query_one(
            &format!(
                "SELECT jsonb_build_object('run',to_jsonb(r)-'hold_code'-'held_at'-'snapshot',
                   'step',to_jsonb(j)-'updated_at'-'next_attempt_at')
                 FROM {0}.runs r JOIN {0}.jobs j ON j.run_id=r.run_id AND j.step=r.step WHERE r.run_id=$1",
                h.namespace
            ),
            &[&run],
        )
        .await
        .unwrap()
        .get(0)
}

/// The history of a run, and its messages and work for offices.
async fn trail(h: &Harness, run: Uuid) -> Value {
    connect(h)
        .await
        .query_one(
            &format!(
                "SELECT jsonb_build_object(
                   'history',(SELECT jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text) FROM {0}.run_history e WHERE e.run_id=$1),
                   'work',(SELECT jsonb_agg(to_jsonb(w) ORDER BY w.step,w.visit) FROM {0}.run_work w WHERE w.run_id=$1))",
                h.namespace
            ),
            &[&run],
        )
        .await
        .unwrap()
        .get(0)
}

async fn mark(h: &Harness, run: Uuid) {
    h.sql(&format!(
        "UPDATE {{schema}}.runs SET {HOLD} WHERE run_id='{run}'"
    ))
    .await;
}

async fn lift(h: &Harness, run: Uuid) {
    h.sql(&format!(
        "UPDATE {{schema}}.runs SET hold_code=NULL,held_at=NULL WHERE run_id='{run}'"
    ))
    .await;
}

#[tokio::test]
async fn a_hold_covers_the_state_of_a_live_run_and_gives_it_back() {
    for (outcomes, state) in [
        (None, "running"),
        (Some(vec![uncertain()]), "attention"),
        (Some(vec![stopped_runs::forbidden()]), "failed"),
    ] {
        let h = harness().await;
        let run = h.admit().await;
        if let Some(outcomes) = outcomes {
            let worker = Worker::new(h.store.clone(), Fake::new(outcomes));
            while worker.tick().await.unwrap() {}
        }
        let before = h.store.status(run).await.unwrap();
        assert_eq!(before.state, state);

        mark(&h, run).await;
        let held = h.store.status(run).await.unwrap();
        assert_eq!(
            (held.state.as_str(), held.failure_code.as_deref()),
            ("attention", Some("definition-refused")),
            "{state}"
        );
        assert_eq!(held.failure_path, None);
        assert!(held.stopped_at > before.stopped_at, "{state}");
        assert!(held.stopped_at.is_some());

        lift(&h, run).await;
        let after = h.store.status(run).await.unwrap();
        assert_eq!(
            (after.state, after.failure_code, after.stopped_at),
            (before.state, before.failure_code, before.stopped_at)
        );
    }
}

#[tokio::test]
async fn a_hold_says_nothing_about_a_run_that_has_ended() {
    let h = harness().await;
    let run = finish_admitted_run(&h).await;
    let before = h.store.status(run).await.unwrap();
    mark(&h, run).await;
    let after = h.store.status(run).await.unwrap();
    assert_eq!(
        (after.state, after.failure_code, after.stopped_at),
        (before.state, before.failure_code, before.stopped_at)
    );
}

#[tokio::test]
async fn a_worker_that_holds_a_run_leaves_its_step_as_it_was() {
    let h = harness().await;
    let run = h.admit().await;
    let doubted = harness().await;
    let doubt = unstarted_retry(&doubted).await;
    for (h, run, uncertain) in [(&h, run, false), (&doubted, doubt, true)] {
        let before = stored(h, run).await;
        assert_eq!(before["step"]["state"], "pending");
        assert_eq!(before["step"]["uncertain"], uncertain);
        h.incompatible_snapshot(run).await;
        let fake = Fake::new(vec![]);
        let worker = Worker::new(h.store.clone(), fake.clone());
        while worker.tick().await.unwrap() {}
        assert_eq!(stored(h, run).await, before, "uncertain: {uncertain}");
        assert!(fake.requests.lock().unwrap().is_empty());
        let status = h.store.status(run).await.unwrap();
        assert_eq!(status.failure_code.as_deref(), Some("definition-refused"));
    }

    // Read again and not held any more, the run goes on from there.
    h.replace_protected(run, "snapshot", &h.definition.snapshot().unwrap())
        .await;
    let refusal = h.store.retry_same(run, "binding-a").await.unwrap_err();
    assert_eq!(refusal.code, "retry-refused", "only a start lifts the hold");
    assert!(
        refusal.message.contains("restart the service"),
        "{refusal:?}"
    );
    lift(&h, run).await;
    drain_worker(&h.store, vec![], 5).await;
    assert_eq!(h.store.status(run).await.unwrap().state, "finished");
}

/// Hold a run the way a worker does.
async fn refuse(h: &Harness, run: Uuid) {
    h.incompatible_snapshot(run).await;
    mark(h, run).await;
}

fn why() -> CoordinatorReason {
    attested_reason(CoordinatorReasonCode::RequestWithdrawn, "held-run")
}

async fn cancel(h: &Harness, run: Uuid) -> registry_coordinator::store::RunStatus {
    h.store
        .cancel_owned(run, &actor("operator", true), &why())
        .await
        .expect("a held run can be cancelled")
}

/// The state, code and doubt that a reader sees, and the state of the step.
async fn end(h: &Harness, run: Uuid) -> (String, Option<String>, bool, String) {
    let status = h.store.status(run).await.unwrap();
    let step = stored(h, run).await["step"]["state"]
        .as_str()
        .unwrap()
        .to_owned();
    (status.state, status.failure_code, status.uncertain, step)
}

/// Every state that the current step of a held run can have, ended by a cancel
/// and by the limit. A readable reader never sees `cancelled` while a call may
/// have taken effect.
#[tokio::test]
async fn a_held_run_ends_by_a_cancel_and_at_its_limit() {
    for (case, cancelled, expired, doubt, step) in [
        ("never sent", "cancelled", "expired", false, "cancelled"),
        (
            "to repeat",
            "cancelled-after-effect",
            "expired",
            true,
            "expired",
        ),
        (
            "no answer",
            "cancelled-after-effect",
            "expired",
            true,
            "unknown",
        ),
        (
            "refused",
            "cancelled-after-effect",
            "expired",
            false,
            "dead-lettered",
        ),
    ] {
        for by_cancel in [true, false] {
            let h = harness().await;
            let run = match case {
                "never sent" => h.admit().await,
                "to repeat" => unstarted_retry(&h).await,
                _ => {
                    let outcome = match case {
                        "no answer" => uncertain(),
                        _ => stopped_runs::forbidden(),
                    };
                    let run = h.admit().await;
                    drain_worker(&h.store, vec![outcome], 9).await;
                    run
                }
            };
            refuse(&h, run).await;
            h.store.sweep_held_runs().await;
            assert_eq!(end(&h, run).await.0, "attention", "{case}: not yet");
            let (state, code) = if by_cancel {
                cancel(&h, run).await;
                (cancelled, "cancelled")
            } else {
                pass_every_limit(&h).await;
                assert!(!h.store.sweep_held_runs().await, "{case}");
                (expired, "deadline-reached")
            };
            assert_eq!(
                end(&h, run).await,
                (state.into(), Some(code.into()), doubt, step.into()),
                "{case}, by a cancel: {by_cancel}"
            );
            // Nothing starts for an ended run. While its receipt is unknown,
            // `doctor` still counts it among the definitions to restore.
            let counted = h.store.doctor().await.unwrap().held_run_count;
            assert_eq!(counted, i64::from(doubt), "{case}");
            let fake = Fake::new(vec![]);
            assert!(!Worker::new(h.store.clone(), fake.clone())
                .tick()
                .await
                .unwrap());
            assert!(fake.requests.lock().unwrap().is_empty());
            let effects = h.store.inspect(run, "binding-a").await.unwrap().effects;
            assert_eq!(
                effects
                    .iter()
                    .map(|effect| effect.step.as_str())
                    .collect::<Vec<_>>(),
                if doubt { vec!["message"] } else { vec![] },
                "{case}"
            );
        }
    }
}

/// An attempt in flight comes first. The cancel waits for it, and the limit
/// comes back for the run.
#[tokio::test]
async fn an_attempt_in_flight_is_not_ended_under_its_worker() {
    for by_cancel in [true, false] {
        let h = harness().await;
        let run = h.admit().await;
        h.sql("UPDATE {schema}.jobs SET state='leased',attempt=1,attempt_started_at=clock_timestamp()-interval '1 minute',lease_expires_at=clock_timestamp()+interval '1 hour',lease_token=gen_random_uuid(),next_attempt_at=NULL WHERE state='pending'").await;
        refuse(&h, run).await;
        if by_cancel {
            assert_eq!(cancel(&h, run).await.state, "attention");
        } else {
            pass_every_limit(&h).await;
        }
        assert!(!h.store.sweep_held_runs().await);
        assert_eq!(end(&h, run).await.3, "leased", "by a cancel: {by_cancel}");

        h.sql("UPDATE {schema}.jobs SET lease_expires_at=clock_timestamp()-interval '1 second' WHERE state='leased'").await;
        assert!(!h.store.sweep_held_runs().await);
        let state = if by_cancel { "cancelled" } else { "expired" };
        assert_eq!(end(&h, run).await.0, state);
    }
}

/// One run that cannot be ended does not keep the others from ending.
#[tokio::test]
async fn a_held_run_that_cannot_be_ended_does_not_stop_the_others() {
    let h = harness().await;
    let first = h.admit().await;
    let second = admit_run(&h, &actor("synthetic-producer", false), "other", true).await;
    refuse(&h, first).await;
    refuse(&h, second).await;
    h.sql(&format!(
        "UPDATE {{schema}}.runs SET snapshot='{{}}'::jsonb WHERE run_id='{first}'"
    ))
    .await;
    pass_every_limit(&h).await;
    assert!(h.store.sweep_held_runs().await, "the failure is reported");
    assert_eq!(end(&h, first).await.0, "attention");
    assert_eq!(end(&h, second).await.0, "expired");
}

async fn connect(h: &Harness) -> tokio_postgres::Client {
    let (client, connection) = tokio_postgres::connect(&h.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(connection);
    client
}

/// Wait until so many others wait for a lock of this transaction, also in a row.
async fn wait_until_blocked(tx: &tokio_postgres::Transaction<'_>, others: i64) {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let blocked: i64 = tx
                .query_one(
                    "WITH RECURSIVE waiting(pid) AS (
                       SELECT pg_backend_pid()
                       UNION SELECT l.pid FROM pg_locks l JOIN waiting w ON w.pid=ANY(pg_blocking_pids(l.pid)) WHERE NOT l.granted)
                     SELECT count(*)-1 FROM waiting",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            if blocked == others {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the others wait for the lock");
}

/// Two people, or a person and the limit, end a held run at the same moment.
/// One of them ends it, and the other changes nothing.
#[tokio::test]
async fn a_held_run_ends_once_when_two_end_it_together() {
    for with_sweep in [false, true] {
        let h = harness().await;
        let run = h.admit().await;
        refuse(&h, run).await;
        if with_sweep {
            pass_every_limit(&h).await;
        }
        let mut client = connect(&h).await;
        let tx = client.transaction().await.unwrap();
        tx.execute(
            &format!(
                "SELECT 1 FROM {}.jobs WHERE run_id=$1 FOR UPDATE",
                h.namespace
            ),
            &[&run],
        )
        .await
        .unwrap();
        let person = |name: &'static str| {
            let store = h.store.clone();
            tokio::spawn(async move {
                store
                    .cancel_owned(run, &actor(name, true), &why())
                    .await
                    .unwrap()
                    .state
            })
        };
        let first = person("operator");
        let second = if with_sweep {
            let store = h.store.clone();
            tokio::spawn(async move {
                assert!(!store.sweep_held_runs().await);
                store.status(run).await.unwrap().state
            })
        } else {
            person("another-operator")
        };
        wait_until_blocked(&tx, 2).await;
        tx.commit().await.unwrap();
        let (first, second) = (first.await.unwrap(), second.await.unwrap());
        assert_eq!(first, second, "both see the same end");
        let allowed: &[&str] = if with_sweep {
            &["cancelled", "expired"]
        } else {
            &["cancelled"]
        };
        assert!(allowed.contains(&first.as_str()), "{first}");
        let ends: i64 = connect(&h)
            .await
            .query_one(
                &format!(
                    "SELECT count(*) FROM {}.run_history WHERE run_id=$1 AND kind='ended'",
                    h.namespace
                ),
                &[&run],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(ends, 1, "with the sweep: {with_sweep}");
    }
}

/// A worker stood still past its lease, and the held run ended meanwhile. Its
/// late answer changes nothing, and the doubt stays for a receipt.
#[tokio::test]
async fn a_late_answer_changes_nothing_after_a_held_run_ended() {
    for by_cancel in [true, false] {
        let h = harness().await;
        let run = h.admit().await;
        let fake = Arc::new(Fake {
            outcomes: Mutex::new(VecDeque::new()),
            requests: Mutex::new(vec![]),
            allowed: true,
            entered: Notify::new(),
            release: Some(Semaphore::new(0)),
        });
        let worker = Worker::new(h.store.clone(), fake.clone());
        reach_message(&worker).await;
        let attempt = tokio::spawn(async move { worker.tick().await });
        fake.entered.notified().await;
        refuse(&h, run).await;
        h.sql("UPDATE {schema}.jobs SET attempt_started_at=clock_timestamp()-interval '60 seconds',lease_expires_at=clock_timestamp()-interval '1 second' WHERE state='leased'").await;
        let expected = if by_cancel {
            cancel(&h, run).await;
            "cancelled-after-effect"
        } else {
            pass_every_limit(&h).await;
            assert!(!h.store.sweep_held_runs().await);
            "expired"
        };
        let ended = end(&h, run).await;
        assert_eq!((ended.0.as_str(), ended.2), (expected, true));
        let before = (stored(&h, run).await, trail(&h, run).await);
        fake.release.as_ref().unwrap().add_permits(1);
        // Whether the worker reports its lost lease is not the point here.
        let _late = attempt.await.unwrap();
        let after = (stored(&h, run).await, trail(&h, run).await);
        assert_eq!(after, before, "by a cancel: {by_cancel}");
    }
}

/// Another service lifts the hold after the sweep found the run. The run can be
/// read again there, so its own workflow decides how it ends.
#[tokio::test]
async fn the_sweep_leaves_a_run_whose_hold_was_lifted_meanwhile() {
    let h = harness().await;
    let run = h.admit().await;
    refuse(&h, run).await;
    pass_every_limit(&h).await;
    let mut client = connect(&h).await;
    let tx = client.transaction().await.unwrap();
    tx.execute(
        &format!(
            "UPDATE {}.runs SET hold_code=NULL,held_at=NULL WHERE run_id=$1",
            h.namespace
        ),
        &[&run],
    )
    .await
    .unwrap();
    let store = h.store.clone();
    let sweep = tokio::spawn(async move { store.sweep_held_runs().await });
    wait_until_blocked(&tx, 1).await;
    tx.commit().await.unwrap();
    assert!(!sweep.await.unwrap());
    let kept = end(&h, run).await;
    assert_eq!((kept.0.as_str(), kept.3.as_str()), ("running", "pending"));
}

/// After the return to an earlier release, a saved command or the saved outputs
/// may be some that this version does not know. An office may then still have a
/// review.
#[tokio::test]
async fn an_unknown_command_or_output_may_be_an_open_review() {
    let command = "UPDATE {schema}.jobs SET command='{}'::jsonb WHERE command IS NOT NULL";
    let outputs = "UPDATE {schema}.runs SET outputs='{}'::jsonb";
    for (unknown, by_cancel) in [
        (command, true),
        (command, false),
        (outputs, true),
        (outputs, false),
    ] {
        let h = harness().await;
        let run = h.admit().await;
        drain_worker(&h.store, vec![stopped_runs::forbidden()], 9).await;
        h.sql(unknown).await;
        refuse(&h, run).await;
        let expected = if by_cancel {
            cancel(&h, run).await;
            "cancelled-after-effect"
        } else {
            pass_every_limit(&h).await;
            assert!(!h.store.sweep_held_runs().await);
            "expired"
        };
        let ended = end(&h, run).await;
        assert_eq!(
            (ended.0.as_str(), ended.1.as_deref()),
            (expected, Some("review-left-open")),
            "{unknown}"
        );
    }
}

/// Answers a receipt lookup and refuses to send anything.
struct Lookup {
    binding: &'static str,
    answer: Value,
}
#[async_trait]
impl AdapterSet for Lookup {
    fn binding_digest(&self) -> &str {
        self.binding
    }
    async fn call(&self, _: &CallRequest) -> CallOutcome {
        panic!("a receipt check must not send a command")
    }
    async fn reconcile(
        &self,
        _: &CallRequest,
        _: Option<&Value>,
    ) -> registry_coordinator::protocol::ReconciliationOutcome {
        registry_coordinator::protocol::ReconciliationOutcome::Confirmed(self.answer.clone())
    }
}

/// A receipt settles the doubt of a run that ended without its definition, also
/// when a later version reads that definition again. A payment is no exception.
#[tokio::test]
async fn a_receipt_settles_an_ended_run_from_its_saved_command() {
    let payment = json!({
        "disbursementId": "00000000-0000-4000-8000-000000000201",
        "instructionRecordId": "00000000-0000-4000-8000-000000000001",
        "instructionId": "00000000-0000-4000-8000-000000000301",
        "instructionVersion": 7,
        "bindingRevision": "sha256:synthetic-g2p-binding",
        "simulation": true
    });
    for (kind, answer) in [("message", receipt()), ("payment", payment)] {
        for readable in [false, true] {
            for repeated in [false, true] {
                let (h, run, _) =
                    restore_pending::pending_work(kind, Utc::now() - Duration::seconds(1)).await;
                drain_worker(&h.store, vec![uncertain()], 5).await;
                assert!(h.store.status(run).await.unwrap().uncertain, "{kind}");
                if repeated {
                    // An allowed retry that has not started: its step expires.
                    h.sql("UPDATE {schema}.jobs SET state='pending',attempt=0,next_attempt_at=clock_timestamp(),attempt_started_at=NULL,dead_lettered_at=NULL WHERE uncertain").await;
                }
                refuse(&h, run).await;
                let operator = actor("operator", true);
                let check = |binding, answer: &Value| {
                    let lookup = Lookup {
                        binding,
                        answer: answer.clone(),
                    };
                    let (store, operator) = (h.store.clone(), operator.clone());
                    async move {
                        let refusal =
                            registry_coordinator::CoordinatorError::new("still-held", "held");
                        store
                            .reconcile_ended(run, &operator, &why(), &lookup, refusal)
                            .await
                    }
                };
                let held = check("binding-a", &answer).await.unwrap_err();
                assert_eq!(held.code, "still-held", "the next step is unknown");

                assert_eq!(cancel(&h, run).await.state, "cancelled-after-effect");
                let moved = check("binding-b", &answer).await.unwrap_err();
                assert_eq!(moved.code, "binding-conflict");
                let odd = check("binding-a", &json!({"id": 1})).await.unwrap_err();
                assert_eq!(odd.code, "reconcile-refused");
                assert!(end(&h, run).await.2, "{kind}: the doubt stays");

                if readable {
                    h.replace_protected(run, "snapshot", &h.definition.snapshot().unwrap())
                        .await;
                    h.store
                        .reconcile_owned(
                            run,
                            "binding-a",
                            &operator,
                            &why(),
                            &Lookup {
                                binding: "binding-a",
                                answer: answer.clone(),
                            },
                        )
                        .await
                        .unwrap();
                } else {
                    check("binding-a", &answer).await.unwrap();
                }
                assert_eq!(
                    end(&h, run).await,
                    (
                        "cancelled-after-effect".into(),
                        Some("cancelled".into()),
                        false,
                        "delivered".into()
                    ),
                    "{kind}, readable: {readable}, repeated: {repeated}"
                );
                let fake = Fake::new(vec![]);
                assert!(!Worker::new(h.store.clone(), fake).tick().await.unwrap());
                let effects = h.store.inspect(run, "binding-a").await.unwrap().effects;
                assert_eq!(
                    serde_json::to_value(effects[0].state).unwrap(),
                    "accepted",
                    "{kind}"
                );
            }
        }
    }
}

/// A held run does not stop the recovery of the whole deployment, and neither
/// does the doubt of a run that has ended.
#[tokio::test]
async fn a_restore_goes_on_beside_held_and_doubted_runs() {
    let h = harness().await;
    let doubted = unstarted_retry(&h).await;
    refuse(&h, doubted).await;
    cancel(&h, doubted).await;
    let held = admit_run(&h, &actor("synthetic-producer", false), "held", true).await;
    refuse(&h, held).await;
    let operator = actor("operator", true);
    let restore = attested_reason(CoordinatorReasonCode::DatabaseRestore, "restored-backup");
    h.store.set_restore_hold(&operator, &restore).await.unwrap();
    pass_every_limit(&h).await;
    h.store.sweep_held_runs().await;
    assert_eq!(
        end(&h, held).await.3,
        "pending",
        "nothing ends under a restore hold"
    );
    h.store
        .complete_execution_recovery(&operator, &restore, true, true)
        .await
        .unwrap();
    h.store
        .release_restore_hold(&operator, &restore)
        .await
        .unwrap();
    let (state, code, doubt, step) = end(&h, doubted).await;
    assert_eq!(
        (state.as_str(), code.as_deref(), doubt, step.as_str()),
        ("cancelled-after-effect", Some("cancelled"), true, "expired"),
        "the doubt itself stays"
    );
    assert_eq!(end(&h, held).await.3, "dead-lettered");
}

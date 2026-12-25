// SPDX-License-Identifier: Apache-2.0
//! A request for a correction tells the applicant once, and the case goes on
//! whatever becomes of the message.
use super::*;
use registry_coordinator::{
    protocol::ReconciliationOutcome, store::RunListFilter, CoordinatorError,
};
use registry_platform_testing::CapturedDiagnosticLogs;

const NO_REASON: &str = "The office gave no reason. Please check the whole application.";

/// The wait for the corrected version sends the public reason.
const NOTICE: [(&str, &str, &str); 2] = [
    (
        "workflow.yaml",
        "operations:\n  read-application:\n",
        "operations:\n  tell-applicant:\n    uses: messaging.submit-message/v1\n    connection: notices\n  read-application:\n",
    ),
    (
        "workflow.yaml",
        "      submittedAtField: submittedAt\n",
        r#"      submittedAtField: submittedAt
      notice:
        operation: tell-applicant
        withoutReason: The office gave no reason. Please check the whole application.
        input:
          type: fields
          fields:
            senderProfile: {type: literal, value: transactional}
            to: {type: literal, value: {email: applicant@example.invalid}}
            template: {type: literal, value: {id: correction-asked, version: '1'}}
            locale: {type: literal, value: en}
            data:
              type: fields
              fields:
                version: {type: step, step: await-review, path: /subject/version}
                reason: {type: step, step: await-review, path: /publicReason}
"#,
    ),
];

impl Journey {
    /// A case that waits for its first decision and then tells the applicant.
    async fn telling() -> Self {
        Self::telling_with(&[]).await
    }

    async fn telling_with(changes: &[(&str, &str, &str)]) -> Self {
        let h = Self::start_with(&[changes, &NOTICE[..]].concat()).await;
        h.clear_reports();
        h.drain().await;
        h
    }

    async fn return_it(&self, reason: Option<&'static str>, faults: Vec<MessageFault>) {
        self.world(|world| {
            world.reason = reason;
            world.message_faults = faults.into();
        });
        self.decide(REVIEW, "changes-requested").await;
    }

    /// The accepted messages, in the order of the versions they are about.
    fn told(&self) -> Vec<(String, String)> {
        let world = self.products.world.lock().unwrap();
        let mut told: Vec<_> = world
            .messages
            .values()
            .map(|message| {
                let data = |name: &str| message["data"][name].as_str().unwrap().to_owned();
                (data("version"), data("reason"))
            })
            .collect();
        told.sort();
        told
    }

    /// Every attempt to send a message.
    fn sent(&self) -> Vec<CallRequest> {
        let world = self.products.world.lock().unwrap();
        world
            .calls
            .iter()
            .filter(|call| call.operation == Operation::SubmitMessage)
            .cloned()
            .collect()
    }

    /// The state of the message of each round.
    async fn notices(&self) -> Vec<(i32, String)> {
        let kept = self.inspect().await.reminders;
        assert!(kept.iter().all(|notice| notice.step == "await-revision"));
        kept.into_iter()
            .map(|notice| (notice.visit, notice.state))
            .collect()
    }

    async fn listed(&self, filter: RunListFilter) -> bool {
        let flows = std::slice::from_ref(&self.definition.workflow.id);
        let page = self
            .store
            .list_owned_page(10, None, filter, &operator(), flows)
            .await
            .unwrap();
        page.runs.iter().any(|run| run.run_id == self.run)
    }
}

fn said(version: &str, reason: &str) -> (String, String) {
    (version.to_owned(), reason.to_owned())
}

fn rejected() -> RunListFilter {
    RunListFilter {
        rejected_reminders: true,
        ..RunListFilter::default()
    }
}

fn retry() -> RunListFilter {
    RunListFilter {
        retry_reminders: true,
        ..RunListFilter::default()
    }
}

/// The codes of the lines about one run, with the step they name.
fn lines(logs: &CapturedDiagnosticLogs) -> Vec<(String, String)> {
    let text = logs.text();
    text.lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap()["fields"].clone())
        .filter(|fields| fields["message"] == "a run needs a person")
        .map(|fields| {
            let member = |name: &str| fields[name].as_str().unwrap().to_owned();
            (member("step"), member("code"))
        })
        .collect()
}

fn refused(code: &str) -> MessageFault {
    MessageFault::Answer(CallOutcome::Refused { code: code.into() })
}

#[tokio::test]
async fn each_request_for_a_correction_tells_the_applicant_once_with_its_own_reason() {
    let h = Journey::telling().await;
    h.return_it(Some("The house number is missing."), vec![])
        .await;
    h.assert_at("read-application").await;
    let first = said("1", "The house number is missing.");
    assert_eq!(h.told(), std::slice::from_ref(&first));
    // Later looks at the register send nothing more.
    h.check_again().await;
    h.check_again().await;
    assert_eq!(h.sent().len(), 1);

    h.resubmit().await;
    h.assert_at("await-review").await;
    h.return_it(None, vec![]).await;
    h.assert_at("read-application").await;
    assert_eq!(h.told(), [first, said("2", NO_REASON)]);
    let sent = h.sent();
    let keys = keys(&sent);
    assert_eq!(keys.len(), 2);
    assert_ne!(keys[0], keys[1]);
    assert_eq!(
        h.notices().await,
        [(1, "accepted".into()), (2, "accepted".into())]
    );
    assert!(!h.listed(rejected()).await);

    h.resubmit().await;
    h.decide(REVIEW, "approved").await;
    assert_eq!(h.inspect().await.run.outcome.as_deref(), Some("approved"));
    assert_eq!(h.sent().len(), 2);
}

/// Around each of the two commits that surround the send, a worker stops or
/// loses the answer. The key and the text stay the same, so Messaging keeps
/// one message.
#[tokio::test]
async fn a_stop_or_a_lost_reply_around_the_send_leaves_one_message() {
    for (fault, stops) in [
        (MessageFault::StopBefore, true),
        (MessageFault::After(Fault::StopWorker), true),
        (MessageFault::After(Fault::LoseReply), false),
    ] {
        let h = Journey::telling().await;
        if stops {
            tokio::select! {
                () = h.return_it(None, vec![fault]) => panic!("the worker stops during the send"),
                () = h.products.stopped.notified() => {}
            }
            assert_eq!(h.notices().await, [(1, "unknown".into())]);
            h.sql(
                "UPDATE {schema}.jobs SET lease_expires_at=clock_timestamp() WHERE state='leased'",
            )
            .await;
            h.drain().await;
            if h.inspect().await.run.state == "attention" {
                h.store.retry_same(h.run, "binding-a").await.unwrap();
            }
        } else {
            h.return_it(None, vec![fault]).await;
            h.assert_at("read-application").await;
            assert_eq!(h.notices().await, [(1, "unknown".into())]);
        }
        h.check_again().await;
        h.assert_at("read-application").await;
        assert_eq!(h.told(), [said("1", NO_REASON)]);
        assert_eq!(h.notices().await, [(1, "accepted".into())]);
        let sent = h.sent();
        assert_eq!(sent.len(), 2);
        assert_eq!(keys(&sent[..1]), keys(&sent[1..]));
        assert_eq!(sent[0].input, sent[1].input);
    }
}

/// A refusal while an earlier attempt is in doubt proves nothing about it. The
/// log still says what a person has to repair.
#[tokio::test]
async fn a_refusal_after_a_lost_reply_leaves_the_message_unconfirmed() {
    let h = Journey::telling().await;
    let faults = vec![
        MessageFault::After(Fault::LoseReply),
        refused("product-forbidden"),
        refused("product-forbidden"),
        refused("product-refused"),
        refused("product-refused"),
    ];
    let logs = CapturedDiagnosticLogs::default();
    {
        let _capture = tracing::dispatcher::set_default(&logs.subscriber());
        h.return_it(None, faults).await;
        for _ in 0..4 {
            h.check_again().await;
        }
    }
    // The log names each code once, however often the register is read.
    let told = |code: &str| ("await-revision".to_owned(), code.to_owned());
    assert_eq!(
        lines(&logs),
        [told("notice-not-allowed"), told("notice-refused")]
    );
    assert_eq!(h.notices().await, [(1, "unknown".into())]);
    h.check_again().await;
    assert_eq!(h.notices().await, [(1, "accepted".into())]);
    assert_eq!(h.told().len(), 1);
}

/// Messaging keeps a used key after it erased the receipt and even the message
/// record. It then answers `idempotency.expired` and sends nothing, so asking
/// again is over and the message stays unconfirmed.
#[tokio::test]
async fn a_message_whose_receipt_expired_is_not_sent_again_and_stays_unconfirmed() {
    let h = Journey::telling().await;
    let logs = CapturedDiagnosticLogs::default();
    {
        let _capture = tracing::dispatcher::set_default(&logs.subscriber());
        let faults = vec![
            MessageFault::After(Fault::LoseReply),
            MessageFault::Answer(CallOutcome::ReceiptExpired),
        ];
        h.return_it(None, faults).await;
        for _ in 0..3 {
            h.check_again().await;
            h.assert_at("read-application").await;
        }
    }
    assert_eq!(h.sent().len(), 2);
    assert_eq!(h.told().len(), 1);
    assert_eq!(h.notices().await, [(1, "unknown".into())]);
    let unknown = RunListFilter {
        unknown_reminders: true,
        ..RunListFilter::default()
    };
    assert!(h.listed(unknown).await);
    assert_eq!(logs.text().matches("notice-unconfirmed").count(), 1);

    // The next request for a correction has a message of its own.
    h.resubmit().await;
    h.return_it(None, vec![]).await;
    let states = [(1, "unknown".into()), (2, "accepted".into())];
    assert_eq!(h.notices().await, states);
}

#[tokio::test]
async fn an_outage_of_messaging_delays_only_the_message() {
    let h = Journey::telling().await;
    let away = || {
        MessageFault::Answer(CallOutcome::Retryable {
            code: "transport-unavailable".into(),
            retry_after: None,
        })
    };
    let faults = vec![away(), refused("product-forbidden"), away()];
    h.return_it(Some("The plan is unreadable."), faults).await;
    for _ in 0..2 {
        h.assert_at("read-application").await;
        assert_eq!(h.notices().await, [(1, "retry".into())]);
        assert!(h.told().is_empty());
        assert!(h.listed(retry()).await);
        h.check_again().await;
    }
    // Messaging and the access of the service are back.
    h.check_again().await;
    h.assert_at("read-application").await;
    assert_eq!(h.told(), [said("1", "The plan is unreadable.")]);
    assert_eq!(h.notices().await, [(1, "accepted".into())]);
    assert!(!h.listed(retry()).await);
    h.check_again().await;
    assert_eq!(h.sent().len(), 4);
    h.resubmit().await;
    h.assert_at("await-review").await;
}

/// Messaging answers an outage with 503, which says nothing about the message.
/// If the wait ends before Messaging is back, only a receipt could settle it.
#[tokio::test]
async fn an_answered_outage_leaves_the_message_unconfirmed_after_the_wait() {
    let h = Journey::telling().await;
    let unavailable = || {
        MessageFault::Answer(CallOutcome::Uncertain {
            code: "transport-uncertain".into(),
        })
    };
    h.return_it(None, vec![unavailable(), unavailable()]).await;
    h.assert_at("read-application").await;
    let unknown = || RunListFilter {
        unknown_reminders: true,
        ..RunListFilter::default()
    };
    assert_eq!(h.notices().await, [(1, "unknown".into())]);
    assert!(h.listed(unknown()).await && !h.listed(retry()).await);

    h.resubmit().await;
    h.assert_at("await-review").await;
    h.decide(REVIEW, "approved").await;
    assert_eq!(h.inspect().await.run.outcome.as_deref(), Some("approved"));
    assert!(h.told().is_empty(), "the message never arrived");
    assert_eq!(h.sent().len(), 2);
    let why = CoordinatorReason {
        reason_code: CoordinatorReasonCode::ResponseLost,
        operator_reference: Some(OperatorReference::parse("outage-1").unwrap()),
    };
    let refusal = h
        .store
        .reconcile_reminder_owned(
            h.run,
            "await-revision",
            1,
            &operator(),
            &why,
            h.products.as_ref(),
        )
        .await
        .unwrap_err();
    assert_eq!(refusal.code, "reminder-uncertain");
    assert_eq!(h.notices().await, [(1, "unknown".into())]);
    assert!(h.listed(unknown()).await);
    assert_eq!(h.store.doctor().await.unwrap().terminal_payloads, 0);
}

/// What Messaging says about the receipt. It sends nothing.
struct Receipts(ReconciliationOutcome);

#[async_trait]
impl AdapterSet for Receipts {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }
    async fn call(&self, _: &CallRequest) -> CallOutcome {
        panic!("a settlement sends no message")
    }
    async fn reconcile(&self, _: &CallRequest, _: Option<&Value>) -> ReconciliationOutcome {
        match &self.0 {
            ReconciliationOutcome::Confirmed(value) => {
                ReconciliationOutcome::Confirmed(value.clone())
            }
            ReconciliationOutcome::Unresolved { code } => no_receipt(code),
        }
    }
}

fn no_receipt(code: &str) -> ReconciliationOutcome {
    ReconciliationOutcome::Unresolved { code: code.into() }
}

fn settled(reference: &str) -> CoordinatorReason {
    CoordinatorReason {
        reason_code: CoordinatorReasonCode::SettledOutOfBand,
        operator_reference: Some(OperatorReference::parse(reference).unwrap()),
    }
}

/// A person closes a message that nobody can confirm. Messaging is asked first,
/// and only its answer that no receipt exists lets the person close it.
#[tokio::test]
async fn a_person_closes_a_message_only_after_messaging_has_no_receipt() {
    for receipt in [false, true] {
        let h = Journey::telling().await;
        let lost = || {
            MessageFault::Answer(CallOutcome::Uncertain {
                code: "transport-uncertain".into(),
            })
        };
        h.return_it(None, vec![lost(), lost()]).await;
        let settle = |answer: ReconciliationOutcome, reference: &'static str| {
            let (h, answer) = (&h, Receipts(answer));
            async move {
                h.store
                    .settle_reminder_owned(
                        h.run,
                        "await-revision",
                        1,
                        &operator(),
                        &settled(reference),
                        &answer,
                    )
                    .await
            }
        };
        let missing = || no_receipt("receipt-unresolved");
        let open = settle(missing(), "outage-1").await.unwrap_err();
        assert_eq!(open.code, "reminder-open", "the service still sends it");
        h.resubmit().await;
        h.decide(REVIEW, "approved").await;
        assert_eq!(h.inspect().await.run.state, "finished");
        for (restoring, over, refusal) in [
            (
                "UPDATE {schema}.control SET restore_hold=true",
                "UPDATE {schema}.control SET restore_hold=false",
                "restore-hold",
            ),
            (
                "UPDATE {schema}.runs SET restore_review_required=true",
                "UPDATE {schema}.runs SET restore_review_required=false",
                "reminder-open",
            ),
        ] {
            h.sql(restoring).await;
            let refused = settle(missing(), "outage-1").await.unwrap_err();
            assert_eq!(refused.code, refusal);
            assert_eq!(h.notices().await, [(1, "unknown".into())], "{refusal}");
            h.sql(over).await;
        }

        for code in [
            "observation-unavailable",
            "observation-refused",
            "outcome-unknown",
        ] {
            let refusal = settle(no_receipt(code), "outage-1").await.unwrap_err();
            assert_eq!(refusal.code, "reminder-unanswered", "{code}");
            assert_eq!(h.notices().await, [(1, "unknown".into())], "{code}");
        }
        assert_eq!(h.store.doctor().await.unwrap().terminal_payloads, 0);
        if receipt {
            let answer = ReconciliationOutcome::Confirmed(support::receipt());
            let kept = settle(answer, "outage-1").await.unwrap();
            assert_eq!(kept.reminders[0].state, "accepted", "a receipt wins");
            let late = settle(missing(), "outage-1").await.unwrap_err();
            assert_eq!(late.code, "reminder-refused");
        } else {
            for _ in 0..2 {
                // The second is the same request after a lost answer.
                let closed = settle(missing(), "outage-1").await.unwrap();
                let message = serde_json::to_value(&closed.reminders[0]).unwrap();
                assert_eq!(message["state"], "unknown", "nobody knows it");
                assert_eq!(message["resolvedBy"], "person");
                assert!(message["resolvedAt"].is_string());
            }
            let other = settle(missing(), "outage-2").await.unwrap_err();
            assert_eq!(other.code, "reminder-refused");
            let story = h
                .store
                .history_owned(h.run, 100, None, &operator())
                .await
                .unwrap();
            let story = serde_json::to_value(story).unwrap();
            let results = |kind: &str| -> Vec<Value> {
                let entries = story["items"].as_array().unwrap().iter();
                entries
                    .filter(|entry| entry["kind"] == kind)
                    .map(|entry| entry["result"].clone())
                    .collect()
            };
            assert_eq!(results("reminder-settled"), [json!("resolved-by-person")]);
            assert_eq!(results("operator-action"), [json!("settle-reminder")]);
        }
        let unknown = RunListFilter {
            unknown_reminders: true,
            ..RunListFilter::default()
        };
        assert!(!h.listed(unknown).await && !h.listed(rejected()).await);
        assert_eq!(h.sent().len(), 2, "nothing was sent again");
        assert_eq!(h.store.doctor().await.unwrap().terminal_payloads, 1);
        if !receipt {
            // Messaging finds the receipt after all. It wins over the person.
            let answer = Receipts(ReconciliationOutcome::Confirmed(support::receipt()));
            let (who, why) = (operator(), settled("outage-1"));
            let found = h
                .store
                .reconcile_reminder_owned(h.run, "await-revision", 1, &who, &why, &answer)
                .await
                .unwrap();
            assert_eq!(found.reminders[0].state, "accepted");
            assert!(found.reminders[0].resolved_by.is_none());
        }
    }
}

/// The wait ends first, so nothing sends the message any more and nothing
/// keeps the closed case.
#[tokio::test]
async fn a_message_that_was_never_sent_ends_with_its_wait() {
    let h = Journey::telling().await;
    h.return_it(None, vec![refused("credential-refused")]).await;
    assert_eq!(h.notices().await, [(1, "retry".into())]);
    // The corrected version arrives while the message still cannot be sent.
    let still = refused("credential-refused");
    h.world(|world| world.message_faults.push_back(still));
    let logs = CapturedDiagnosticLogs::default();
    {
        let _capture = tracing::dispatcher::set_default(&logs.subscriber());
        h.resubmit().await;
    }
    h.assert_at("await-review").await;
    // The applicant acted anyway, so nobody has to tell them any more.
    assert!(!logs.text().contains("notice-not-sent"));
    assert_eq!(h.notices().await, [(1, "rejected".into())]);
    h.decide(REVIEW, "approved").await;
    assert_eq!(h.inspect().await.run.outcome.as_deref(), Some("approved"));
    assert!(h.told().is_empty());
    assert!(h.listed(rejected()).await);
    assert_eq!(h.store.doctor().await.unwrap().terminal_payloads, 1);
}

#[tokio::test]
async fn a_refused_message_is_shown_and_the_case_goes_on_waiting() {
    let h = Journey::telling().await;
    let logs = CapturedDiagnosticLogs::default();
    {
        let _capture = tracing::dispatcher::set_default(&logs.subscriber());
        h.return_it(Some("Private street 7"), vec![refused("product-refused")])
            .await;
        h.check_again().await;
    }
    h.assert_at("read-application").await;
    assert_eq!(h.notices().await, [(1, "rejected".into())]);
    assert!(h.told().is_empty());
    assert_eq!(h.sent().len(), 1, "a refused message is not sent again");
    assert!(h.listed(rejected()).await);
    let current = RunListFilter {
        current: true,
        ..rejected()
    };
    assert!(h.listed(current).await);

    let text = logs.text();
    let lines: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap()["fields"].clone())
        .filter(|fields| fields["message"] == "a run needs a person")
        .collect();
    assert_eq!(
        lines,
        [json!({
            "message":"a run needs a person","run":h.run.to_string(),
            "workflow":h.definition.workflow.id,"step":"await-revision",
            "state":"running","code":"notice-refused",
        })]
    );
    assert!(!text.contains("Private street") && !text.contains("applicant@example"));

    h.resubmit().await;
    h.assert_at("await-review").await;
}

#[tokio::test]
async fn no_message_goes_out_after_a_cancel_or_after_the_time_for_the_correction() {
    // The correction is due and the worker has not looked yet.
    let asked = || async {
        let h = Journey::telling().await;
        h.world(|world| {
            world.decisions.insert(REVIEW, "changes-requested");
        });
        h.sql(CHECK_NOW).await;
        let worker = Worker::new(h.store.clone(), h.products.clone());
        while h.inspect().await.run.step != "read-application" {
            assert!(worker.tick().await.unwrap());
        }
        h
    };

    let h = asked().await;
    assert_eq!(h.cancel().await.as_deref(), Ok("cancelled"));
    h.drain().await;
    assert!(h.sent().is_empty());
    assert!(h.notices().await.is_empty());

    // The office finds the case with the message that nobody sent, whichever
    // limit ended the wait.
    for run_limit in [false, true] {
        let h = asked().await;
        let logs = CapturedDiagnosticLogs::default();
        {
            let _capture = tracing::dispatcher::set_default(&logs.subscriber());
            if run_limit {
                h.reach_the_run_limit().await;
            } else {
                h.open_wait_times_out().await;
            }
        }
        assert!(h.sent().is_empty());
        assert_eq!(h.notices().await, [(1, "rejected".into())]);
        assert!(h.listed(rejected()).await);
        let named = ("await-revision".to_owned(), "notice-not-sent".to_owned());
        assert!(lines(&logs).contains(&named), "{}", logs.text());
        let waits = h.inspect().await.waits;
        assert!(waits.iter().all(|wait| wait.step != "read-application"));
    }
}

/// The office decided before its request was withdrawn. The decision comes
/// with the reply to the withdrawal, and so does its reason.
#[tokio::test]
async fn a_decision_that_arrives_through_a_withdrawal_is_told_too() {
    let h = Journey::telling_with(&[TAKE_BACK, &RECORD_APPROVAL[..]].concat()).await;
    h.world(|world| world.reason = Some("Add the site plan."));
    h.answer_late(REVIEW, "changes-requested").await;
    h.assert_at("read-application").await;
    assert_eq!(h.products.withdrawn(REVIEW).len(), 1);
    assert_eq!(h.told(), [said("1", "Add the site plan.")]);
    assert_eq!(h.notices().await, [(1, "accepted".into())]);
}

/// After a restore, a message that had not gone out at the time of the backup
/// may have gone out since. Messaging decides, with the same key.
#[tokio::test]
async fn a_restore_leaves_an_unsent_message_unconfirmed() {
    let h = Journey::telling().await;
    h.return_it(None, vec![refused("credential-refused")]).await;
    assert_eq!(h.notices().await, [(1, "retry".into())]);
    let restored = CoordinatorReason {
        reason_code: CoordinatorReasonCode::DatabaseRestore,
        operator_reference: Some(OperatorReference::parse("restored-backup").unwrap()),
    };
    h.store
        .set_restore_hold(&operator(), &restored)
        .await
        .unwrap();
    assert_eq!(h.notices().await, [(1, "unknown".into())]);
    // The wait ends before anybody could ask again.
    h.sql("UPDATE {schema}.control SET restore_hold=false; UPDATE {schema}.runs SET restore_review_required=false")
        .await;
    h.world(|world| {
        world
            .message_faults
            .push_back(refused("credential-refused"));
    });
    h.open_wait_times_out().await;
    assert_eq!(h.notices().await, [(1, "unknown".into())]);
    assert!(!h.listed(rejected()).await);
}

/// A worker that comes back after its lease must not overwrite what a later
/// attempt found out.
#[tokio::test]
async fn a_refusal_of_an_attempt_without_its_lease_settles_nothing() {
    let h = Journey::telling().await;
    let late = MessageFault::Late(CallOutcome::Refused {
        code: "product-refused".into(),
    });
    h.world(|world| {
        world.message_faults = vec![late].into();
        world.decisions.insert(REVIEW, "changes-requested");
    });
    h.sql(CHECK_NOW).await;
    let worker = Worker::new(h.store.clone(), h.products.clone());
    let late = async {
        while worker.tick().await? {}
        Ok::<_, CoordinatorError>(())
    };
    tokio::pin!(late);
    tokio::select! {
        _ = &mut late => panic!("the answer is late"),
        () = h.products.stopped.notified() => {}
    }
    // Another service takes the step over while the first one stands still.
    h.sql("UPDATE {schema}.jobs SET lease_token=gen_random_uuid() WHERE state='leased'")
        .await;
    h.products.resumed.notify_one();
    // Dispatch refuses the rest of this attempt too.
    assert_eq!(late.await.unwrap_err().code, "worker-unavailable");
    assert_eq!(h.notices().await, [(1, "unknown".into())]);
    assert!(!h.listed(rejected()).await);
}

/// The message comes from a Transform whose check takes a while. The case is not
/// locked during that check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_is_built_before_its_case_is_locked() {
    const TEXT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!";
    let slow = [r#"{type: string, pattern: '^((a|aa)\2?)+$'}"#; 20].join(", ");
    let transform = format!(
        "transforms:\n  tell:\n    runtime: rhai\n    source: functions.rhai\n    entrypoint: tell\n    \
         inputs:\n      reason: {{anyOf: [{slow}, {{type: string}}]}}\n    \
         output: {{operationInput: tell-applicant}}\n  report-request:\n"
    );
    let changes = [
        NOTICE[0],
        (
            "workflow.yaml",
            "      submittedAtField: submittedAt\n",
            "      submittedAtField: submittedAt\n      notice:\n        operation: tell-applicant\n        withoutReason: No reason was given.\n        \
             input:\n          type: transform\n          transform: tell\n          inputs:\n            \
             reason: {type: step, step: await-review, path: /publicReason}\n",
        ),
        ("workflow.yaml", "transforms:\n  report-request:\n", &transform),
        (
            "functions.rhai",
            "fn subject(data) {",
            r#"fn tell(args) {
    #{senderProfile: "transactional", to: #{email: "applicant@example.invalid"}, locale: "en",
      template: #{id: "correction-asked", version: "1"}, data: #{version: "1", reason: args.reason}}
}

fn subject(data) {"#,
        ),
    ];
    // An installed package can have a pattern that a new one cannot have.
    let definition = Definition::load_installed(Journey::files(&changes).path()).unwrap();
    let h = Journey::admit(definition, None).await;
    h.clear_reports();
    h.drain().await;

    let (client, connection) = tokio_postgres::connect(&h.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move { connection.await.unwrap() });
    client
        .batch_execute(&format!("SET search_path TO {}", h.namespace))
        .await
        .unwrap();
    let ended = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let checked = ended.clone();
    // A task of its own, because the check keeps the task that does it.
    let look = tokio::spawn(async move {
        let mut free = 0;
        while !checked.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let row = client
                .query_opt(
                    "SELECT 1 FROM runs r JOIN jobs j USING (run_id,step)
                     WHERE r.step='read-application' AND j.state='leased'
                       AND NOT EXISTS (SELECT 1 FROM run_work w WHERE w.run_id=r.run_id)
                     FOR UPDATE OF r SKIP LOCKED",
                    &[],
                )
                .await
                .unwrap();
            free += u32::from(row.is_some());
        }
        free
    });
    h.return_it(Some(TEXT), vec![]).await;
    ended.store(true, std::sync::atomic::Ordering::SeqCst);
    let free = look.await.unwrap();
    assert_eq!(h.told(), [said("1", TEXT)]);
    assert!(free >= 5, "the case was free {free} times during the check");
}
